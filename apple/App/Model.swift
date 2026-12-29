import AuthenticationServices
import SwiftUI
import UniformTypeIdentifiers

enum Page: Hashable {
    case item(String)
    case edit(String?)
    case settings, devices, importing, showKit, remove
    case kit(Kit)
}

extension Kit: Hashable {
    static func == (a: Kit, b: Kit) -> Bool { a.account == b.account && a.server == b.server }
    func hash(into hasher: inout Hasher) { hasher.combine(account) }
}

@MainActor @Observable
final class Model {
    enum Stage: Equatable { case new, kit(Kit), ready }

    let keeper = Keeper(folder: Keychain.folder, secrets: Keychain())
    var stage: Stage
    var unlocked = false
    var path: [Page] = []
    var rows: [Row] = []
    var search = ""
    var status = SyncStatus()
    var unsent = 0
    private var syncing: Task<Void, Never>?
    private var leaving = UIBackgroundTaskIdentifier.invalid
    private var locking: Task<Void, Never>?

    /// iOS gives an app about 30 seconds after it's left before stopping it.
    /// Waiting longer would mean keys staying in memory for as long as it liked.
    static let grace = 20

    init() { stage = keeper.isSetUp ? .ready : .new }

    // ---- unlocked or not ----

    func opened() async {
        unlocked = true
        stage = .ready
        await reload()
        keepSynced()
    }

    func created(_ kit: Kit) { stage = .kit(kit) }

    func lock() async {
        syncing?.cancel()
        await keeper.lock()
        unlocked = false
        rows = []
        search = ""
        // What someone was typing is worth keeping; it's under the lock screen.
        if case .edit = path.last {} else { path = [] }
    }

    func forgotten() async {
        syncing?.cancel()
        await Suggestions.clear()
        (unlocked, rows, path, stage) = (false, [], [], .new)
    }

    func phaseChanged(to phase: ScenePhase) {
        switch phase {
        case .background where unlocked:
            syncing?.cancel()
            leaving = UIApplication.shared.beginBackgroundTask { [self] in
                Task { await self.lock(); self.left() }
            }
            locking = Task {
                try? await Task.sleep(for: .seconds(Self.grace))
                if !Task.isCancelled { await lock() }
                left()
            }
        case .active:
            locking?.cancel()
            left()
            if unlocked { keepSynced() }
        default: break
        }
    }

    private func left() {
        guard leaving != .invalid else { return }
        UIApplication.shared.endBackgroundTask(leaving)
        leaving = .invalid
    }

    // ---- contents ----

    func reload() async {
        // The AutoFill extension may have changed things too.
        if let found = try? await keeper.list(search: search) { rows = found }
        (status, unsent) = (await keeper.status, await keeper.unsent)
    }

    /// Once now, then every minute while the app is in use.
    func keepSynced() {
        syncing?.cancel()
        syncing = Task {
            while !Task.isCancelled, unlocked {
                await sync()
                try? await Task.sleep(for: .seconds(60))
            }
        }
    }

    func sync() async {
        await keeper.sync()
        await reload()
        await Suggestions.update(from: keeper)
    }

    /// After any change made here.
    func changed() async {
        await reload()
        keepSynced()
    }
}

/// Copied secrets stay on this phone and go after a minute.
func copy(_ text: String) {
    UIPasteboard.general.setItems(
        [[UTType.utf8PlainText.identifier: text]], options: [.localOnly: true, .expirationDate: Date(timeIntervalSinceNow: 60)])
}
