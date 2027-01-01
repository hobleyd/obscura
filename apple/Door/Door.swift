import CryptoKit
import Foundation

/// How the Safari extension asks the app something: over a socket in a folder
/// that only the two of them have. Each shows that it has a key that macOS
/// gives to no one else, or any program could make passwords for the other.
enum Door {
    enum Trouble: Error { case closed, refused, badFolder }

    static let limit = 64 * 1024

    /// Each message, signed for its direction and its question.
    struct Note: Codable {
        var nonce: Data
        var body: Data
        var mark: Data
    }

    static func note(_ body: Data, nonce: Data, from side: Side, key: SymmetricKey) -> Note {
        Note(nonce: nonce, body: body, mark: Data(HMAC<SHA256>.authenticationCode(for: side.rawValue + nonce + body, using: key)))
    }

    static func read(_ data: Data, from side: Side, key: SymmetricKey) throws -> Note {
        guard let note = try? JSONDecoder().decode(Note.self, from: data), note.nonce.count == 32,
            HMAC<SHA256>.isValidAuthenticationCode(note.mark, authenticating: side.rawValue + note.nonce + note.body, using: key)
        else { throw Trouble.refused }
        return note
    }

    /// The same length, so that what's signed can only be read one way.
    enum Side {
        case asker, app
        var rawValue: Data { Data((self == .asker ? "ask:" : "app:").utf8) }
    }

    /// Waits for the answer. `closed` if the app isn't running.
    static func ask(_ body: Data, in folder: URL, key: SymmetricKey, seconds: Int = 10) throws -> Data {
        let line = try Line()
        defer { line.close() }
        line.patience(seconds)
        guard try line.reach(folder, Darwin.connect) else { throw Trouble.closed }
        let nonce = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        try line.write(JSONEncoder().encode(note(body, nonce: nonce, from: .asker, key: key)))
        shutdown(line.handle, SHUT_WR)
        let answer = try read(line.read(), from: .app, key: key)
        guard answer.nonce == nonce else { throw Trouble.refused }
        return answer.body
    }

    /// One end of a socket.
    struct Line {
        var handle: Int32

        init(handle: Int32) { self.handle = handle }

        init() throws {
            handle = socket(AF_UNIX, SOCK_STREAM, 0)
            guard handle >= 0 else { throw Trouble.closed }
            var yes: Int32 = 1
            setsockopt(handle, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
        }

        func close() { _ = Darwin.close(handle) }

        func patience(_ seconds: Int) {
            var time = timeval(tv_sec: seconds, tv_usec: 0)
            for option in [SO_RCVTIMEO, SO_SNDTIMEO] {
                setsockopt(handle, SOL_SOCKET, option, &time, socklen_t(MemoryLayout<timeval>.size))
            }
        }

        /// Binds or connects to the socket in `folder`.
        func reach(_ folder: URL, _ act: (Int32, UnsafePointer<sockaddr>, socklen_t) -> Int32) throws -> Bool {
            var address = sockaddr_un()
            address.sun_family = sa_family_t(AF_UNIX)
            let path = Array(folder.appending(path: "door").path.utf8)
            guard path.count < MemoryLayout.size(ofValue: address.sun_path) else { throw Trouble.badFolder }
            withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path) }
            let size = socklen_t(MemoryLayout<sockaddr_un>.size)
            return withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { act(handle, $0, size) }
            } == 0
        }

        /// All there is, up to the limit.
        func read() throws -> Data {
            var found = Data()
            var part = [UInt8](repeating: 0, count: 8192)
            while true {
                let count = Darwin.read(handle, &part, part.count)
                if count == 0 { return found }
                guard count > 0, found.count + count <= Door.limit else { throw Trouble.refused }
                found.append(contentsOf: part[..<count])
            }
        }

        func write(_ data: Data) throws {
            var rest = data
            while !rest.isEmpty {
                let count = rest.withUnsafeBytes { Darwin.write(handle, $0.baseAddress, $0.count) }
                guard count > 0 else { throw Trouble.closed }
                rest = Data(rest.dropFirst(count))
            }
        }
    }
}

/// The app's side.
final class DoorKeeper: Sendable {
    private let line: Door.Line
    private let source: DispatchSourceRead

    init(in folder: URL, key: SymmetricKey, answer: @escaping @Sendable (Data) async -> Data) throws {
        // Left by the last time the app ran.
        unlink(folder.appending(path: "door").path)
        let line = try Door.Line()
        guard try line.reach(folder, Darwin.bind), chmod(folder.appending(path: "door").path, 0o600) == 0, listen(line.handle, 16) == 0 else {
            line.close()
            throw Door.Trouble.badFolder
        }
        self.line = line
        source = DispatchSource.makeReadSource(fileDescriptor: line.handle, queue: .global())
        source.setEventHandler {
            let handle = accept(line.handle, nil, nil)
            guard handle >= 0 else { return }
            let caller = Door.Line(handle: handle)
            var yes: Int32 = 1
            setsockopt(handle, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
            caller.patience(5)
            // Its own queue, so a caller that says nothing holds up no one else.
            DispatchQueue.global().async {
                guard let data = try? caller.read(), let note = try? Door.read(data, from: .asker, key: key) else { return caller.close() }
                Task {
                    let reply = Door.note(await answer(note.body), nonce: note.nonce, from: .app, key: key)
                    if let data = try? JSONEncoder().encode(reply) { try? caller.write(data) }
                    caller.close()
                }
            }
        }
        source.setCancelHandler { line.close() }
        source.resume()
    }

    func close() { source.cancel() }
}
