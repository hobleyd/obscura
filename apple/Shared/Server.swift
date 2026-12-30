import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

struct ServerError: Error, Equatable {
    /// 0 if it couldn't be reached.
    var status: Int
    var code: String

    /// Worth trying again later without telling anyone it's broken.
    var offline: Bool { status == 0 || status >= 500 || status == 429 }

    var words: String {
        switch code {
        case "unreachable": "The server can't be reached. Check that you're on your home network or VPN."
        case "bad_invite": "That invitation isn't valid. It may have been used already, or be over a week old."
        case "not_found": "The server doesn't know that account."
        case "sign_in_failed": "The server refused the sign-in."
        case "slow_down": "Too many tries. Wait a minute and try again."
        default: "The server answered: \(code)."
        }
    }
}

/// Requests to the person's own server. What they say, and whether to believe
/// the answers, is decided in Rust.
enum Server {
    /// Following a redirect could hand the session to another address.
    private final class NoRedirects: NSObject, URLSessionTaskDelegate {
        func urlSession(
            _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void
        ) { completionHandler(nil) }
    }

    private static let session: URLSession = {
        let c = URLSessionConfiguration.ephemeral
        c.urlCache = nil
        c.httpCookieStorage = nil
        c.httpShouldSetCookies = false
        c.requestCachePolicy = .reloadIgnoringLocalCacheData
        c.timeoutIntervalForRequest = 15
        c.timeoutIntervalForResource = 60
        return URLSession(configuration: c, delegate: NoRedirects(), delegateQueue: nil)
    }()

    /// Have I Been Pwned's list for 5 of the 40 digits of a password's hash.
    /// Empty if it can't be had, which Rust takes for a refusal.
    static func breaches(_ prefix: String) async -> String {
        guard let url = URL(string: "https://api.pwnedpasswords.com/range/\(prefix)") else { return "" }
        var request = URLRequest(url: url, timeoutInterval: 10)
        request.setValue("true", forHTTPHeaderField: "Add-Padding")
        guard let (data, answer) = try? await session.data(for: request), (answer as? HTTPURLResponse)?.statusCode == 200
        else { return "" }
        return String(decoding: data, as: UTF8.self)
    }

    static func send(
        _ method: String, _ server: String, _ path: String, body: String? = nil, token: String? = nil,
        patience: Double = 15
    ) async throws -> String {
        guard let url = URL(string: "\(server)/api/v1\(path)") else { throw Problem("Invalid server address.") }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.timeoutInterval = patience
        if let body {
            request.httpBody = Data(body.utf8)
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        if let token { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        let answer: (Data, URLResponse)
        do {
            answer = try await session.data(for: request)
        } catch {
            throw ServerError(status: 0, code: "unreachable")
        }
        let status = (answer.1 as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let code = (try? JSONDecoder().decode(JSON.self, from: answer.0))?["error"]?.text
            throw ServerError(status: status, code: code ?? "error \(status)")
        }
        return String(decoding: answer.0, as: UTF8.self)
    }
}
