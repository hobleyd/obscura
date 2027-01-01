import AppKit

/// Copied secrets stay on this Mac and go after a minute, or when the app quits.
@MainActor enum Clipboard {
    /// The clipboard's count of changes after ours, so nothing else is cleared.
    private static var ours: Int?

    static func put(_ text: String) {
        let board = NSPasteboard.general
        // Not to the person's other devices.
        board.prepareForNewContents(with: .currentHostOnly)
        board.setString(text, forType: .string)
        // Clipboard managers agree to leave these alone: nspasteboard.org
        board.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        let count = board.changeCount
        ours = count
        Task {
            try? await Task.sleep(for: .seconds(60))
            if ours == count { clear() }
        }
    }

    static func clear() {
        if let ours, NSPasteboard.general.changeCount == ours { NSPasteboard.general.clearContents() }
        ours = nil
    }
}
