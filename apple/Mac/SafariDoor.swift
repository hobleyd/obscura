import AppKit

/// Answers the Safari extension while the app is running.
@MainActor final class SafariDoor {
    private unowned let model: Model
    private let offers: Offers
    private var keeper: DoorKeeper?
    /// Brought here from Safari to unlock, and to be sent back after.
    private var visiting = false

    init?(model: Model) {
        guard let folder = DoorKey.folder, let key = DoorKey.make() else { return nil }
        self.model = model
        offers = Offers(keeper: model.keeper)
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        guard let keeper = try? DoorKeeper(in: folder, key: key, answer: { [weak self] in await self?.answer($0) ?? Data() }) else { return nil }
        self.keeper = keeper
        mark()
    }

    private func answer(_ body: Data) async -> Data {
        guard let ask = try? JSON(parsing: String(decoding: body, as: UTF8.self)) else { return Data() }
        if ask["offer"]?.text == "wake" {
            visiting = !model.unlocked
            return Data(#"{"value":null}"#.utf8)
        }
        guard model.stage == .ready else { return Data(#"{"value":{"offer":false}}"#.utf8) }
        let (answer, changed) = await offers.answer(ask)
        // Pages ask by themselves; only what a person pressed counts as using it.
        if ["make", "use"].contains(ask["offer"]?.text) { model.touch() }
        if changed { Task { await model.changed() } }
        return Data(((try? answer.encoded()) ?? "{}").utf8)
    }

    func opened() {
        mark()
        guard visiting else { return }
        visiting = false
        NSApp.hide(nil)
    }

    func locked() async { await offers.forget() }

    /// Whether there's an account here, for when the app isn't running.
    func mark() {
        guard let marker = DoorKey.marker else { return }
        if model.stage == .ready {
            try? Data().write(to: marker)
        } else {
            try? FileManager.default.removeItem(at: marker)
        }
    }
}
