import AuthenticationServices
import SwiftUI
import UniformTypeIdentifiers
#if os(macOS)
import AppKit
#endif

enum Page: Hashable {
    case item(String)
    case edit(String?)
    case settings, devices, importing, recipe, showKit, remove, newPassword, renew, keysChanged(Bool)
    case kit(Kit)
    case newKit(Kit)
    case shutOut(Device)
    case folder(String), organise
}

extension Kit: Hashable {
    static func == (a: Kit, b: Kit) -> Bool { a.account == b.account && a.server == b.server }
    func hash(into hasher: inout Hasher) { hasher.combine(account) }
}

@MainActor @Observable
final class Model {
    enum Stage: Equatable { case new, kit(Kit), ready }

    #if OBSCURA_TEST
    let keeper = Keeper(folder: TestSecrets.folder, secrets: TestSecrets())
    #else
    let keeper = Keeper(folder: Keychain.folder, secrets: Keychain())
    #endif
    var stage: Stage
    var unlocked = false
    var path: [Page] = []
    var rows: [Row] = []
    var search = ""
    var status = SyncStatus()
    var unsent = 0
    var newcomers: [Device] = []
    private var syncing: Task<Void, Never>?
    /// An edit that leaving the page would lose.
    var unsaved = false

    #if os(macOS)
    /// Locked with no one there, so it waits for them before asking for a finger.
    private(set) var resting = false
    /// Where they chose to go from an edit that isn't saved.
    var wanted: Page?
    private var watching = false
    private var safari: SafariDoor?
    /// By `Moment.running`.
    private var used = 0.0

    /// A Mac app is never stopped, so this is for one left open.
    static let grace = 5 * 60
    static let locks = "Obscura locks when the Mac sleeps, its screen locks or another person uses it, and after \(grace / 60) minutes without being used."
    #else
    private var leaving = UIBackgroundTaskIdentifier.invalid
    private var locking: Task<Void, Never>?

    /// iOS gives an app about 30 seconds after it's left before stopping it.
    /// Waiting longer would mean keys staying in memory for as long as it liked.
    static let grace = 20
    static let locks = "Obscura locks \(grace) seconds after you leave it."
    #endif

    init() { stage = keeper.isSetUp ? .ready : .new }

    // ---- unlocked or not ----

    func opened() async {
        unlocked = true
        stage = .ready
        await reload()
        keepSynced()
        #if os(macOS)
        safari?.opened()
        #endif
    }

    func created(_ kit: Kit) { stage = .kit(kit) }

    func lock() async {
        syncing?.cancel()
        // Out of sight first, whatever the vault is busy with.
        unlocked = false
        #if os(macOS)
        (resting, wanted) = (true, nil)
        #endif
        rows = []
        search = ""
        // What someone was typing is worth keeping; it's under the lock screen.
        if case .edit = path.last {} else { path = [] }
        await keeper.lock()
        #if os(macOS)
        await safari?.locked()
        #endif
    }

    func forgotten() async {
        syncing?.cancel()
        await Suggestions.clear()
        (unlocked, rows, path, stage) = (false, [], [], .new)
        #if os(macOS)
        safari?.mark()
        #endif
    }

    #if os(macOS)
    /// A sidebar is always there to choose from, even during an edit.
    func go(_ page: Page) {
        if unsaved { wanted = page } else { path = [page] }
    }

    func discard(for page: Page) {
        unsaved = false
        (path, wanted) = ([page], nil)
    }

    /// For as long as the app runs.
    func watch() async {
        guard !watching else { return }
        watching = true
        let (here, mac) = (NotificationCenter.default, NSWorkspace.shared.notificationCenter)
        let all = DistributedNotificationCenter.default()
        for name in [NSWorkspace.willSleepNotification, NSWorkspace.screensDidSleepNotification, NSWorkspace.sessionDidResignActiveNotification] {
            on(mac, name) { $0.leave() }
        }
        on(all, Notification.Name("com.apple.screenIsLocked")) { $0.leave() }
        on(all, Notification.Name("com.apple.screenIsUnlocked")) { if NSApp.isActive { $0.resting = false } }
        on(here, NSApplication.didBecomeActiveNotification) {
            $0.resting = false
            if $0.unlocked { $0.keepSynced() }
        }
        on(here, NSApplication.willTerminateNotification) { _ in Clipboard.clear() }

        #if !OBSCURA_TEST
        safari = SafariDoor(model: self)
        #endif

        used = Moment.now.running
        while !Task.isCancelled {
            try? await Task.sleep(for: .seconds(5))
            let now = Moment.now.running
            let idle = CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: CGEventType(rawValue: ~0)!)
            if !unlocked || NSApp.isActive { used = max(used, now - (unlocked ? idle : 0)) }
            if unlocked, now - used >= Double(Self.grace) { await lock() }
        }
    }

    private func on(_ center: NotificationCenter, _ name: Notification.Name, _ act: @escaping @MainActor (Model) -> Void) {
        center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { if let self { act(self) } }
        }
    }

    /// Used from Safari, which `watch` can't see.
    func touch() { used = Moment.now.running }

    private func leave() {
        guard unlocked else { return }
        Task { await lock() }
    }
    #else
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
    #endif

    // ---- contents ----

    /// By name. Only right while nothing is being searched for.
    var folders: [(name: String, rows: [Row])] {
        Dictionary(grouping: rows.filter { !$0.folder.isEmpty }, by: \.folder)
            .map { ($0.key, $0.value) }
            .sorted { $0.0.localizedStandardCompare($1.0) == .orderedAscending }
    }

    func reload() async {
        // The AutoFill extension may have changed things too.
        // It may have locked while this waited.
        if let found = try? await keeper.list(search: search), unlocked { rows = found }
        (status, unsent) = (await keeper.status, await keeper.unsent)
        newcomers = (try? await keeper.newcomers()) ?? []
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

    /// New keys, by way of the new kit if there is one.
    func changeKeys(password: String, next: String? = nil, replace: Bool) async throws {
        if let kit = try await keeper.changeKeys(password: password, next: next, replace: replace) {
            path[path.count - 1] = .newKit(kit)
        } else {
            await keysChanged(false)
        }
    }

    func keysChanged(_ newKit: Bool) async {
        path = [.keysChanged(newKit)]
        await changed()
    }

    /// After any change made here.
    func changed() async {
        await reload()
        keepSynced()
    }
}

/// Copied secrets stay on this device and go after a minute.
@MainActor func copy(_ text: String) {
    #if os(macOS)
    Clipboard.put(text)
    #else
    UIPasteboard.general.setItems(
        [[UTType.utf8PlainText.identifier: text]], options: [.localOnly: true, .expirationDate: Date(timeIntervalSinceNow: 60)])
    #endif
}
