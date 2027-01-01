import AppKit
import SafariServices

/// What extension/src/safari.js talks to. Safari runs it in a process of its
/// own, which passes what it's asked to the app and knows nothing itself.
final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    private struct Ask: Decodable { var offer: String }

    func beginRequest(with context: NSExtensionContext) {
        let message = (context.inputItems.first as? NSExtensionItem)?.userInfo?[SFExtensionMessageKey] as? [String: Any]
        let text = message?["text"] as? String ?? ""
        // It's only used once the answer is ready.
        nonisolated(unsafe) let context = context
        DispatchQueue.global().async {
            let reply = NSExtensionItem()
            reply.userInfo = [SFExtensionMessageKey: ["text": Self.answer(text)]]
            context.completeRequest(returningItems: [reply])
        }
    }

    private static func answer(_ text: String) -> String {
        let body = Data(text.utf8)
        guard let ask = try? JSONDecoder().decode(Ask.self, from: body), body.count < Door.limit / 2 else { return #"{"error":"unexpected data"}"# }
        if ask.offer == "wake" { return wake(body) }
        if let answer = pass(body) { return answer }
        guard ask.offer == "ask" else { return #"{"error":"locked"}"# }
        let ready = DoorKey.marker.map { FileManager.default.fileExists(atPath: $0.path) } ?? false
        return ready ? #"{"value":{"offer":"locked"}}"# : #"{"value":{"offer":false}}"#
    }

    /// Nil if the app isn't running.
    private static func pass(_ body: Data) -> String? {
        guard let folder = DoorKey.folder, let key = DoorKey.find(), let answer = try? Door.ask(body, in: folder, key: key) else { return nil }
        return String(decoding: answer, as: UTF8.self)
    }

    /// Opens the app, or brings it forward, and tells it why.
    private static func wake(_ body: Data) -> String {
        // Obscura.app/Contents/PlugIns/this.appex
        let app = Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        NSWorkspace.shared.openApplication(at: app, configuration: NSWorkspace.OpenConfiguration()) { _, _ in }
        for _ in 0..<20 {
            if let answer = pass(body) { return answer }
            Thread.sleep(forTimeInterval: 0.25)
        }
        return #"{"value":null}"#
    }
}
