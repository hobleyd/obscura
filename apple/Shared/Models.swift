import Foundation

/// JSON as it is, so that fields this version doesn't know survive an edit.
enum JSON: Codable, Hashable, Sendable {
    case null, bool(Bool), int(Int64), double(Double), string(String), array([JSON]), object([String: JSON])

    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() {
            self = .null
        } else if let v = try? c.decode(Bool.self) {
            self = .bool(v)
        } else if let v = try? c.decode(Int64.self) {
            self = .int(v)
        } else if let v = try? c.decode(Double.self) {
            self = .double(v)
        } else if let v = try? c.decode(String.self) {
            self = .string(v)
        } else if let v = try? c.decode([JSON].self) {
            self = .array(v)
        } else {
            self = .object(try c.decode([String: JSON].self))
        }
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let v): try c.encode(v)
        case .int(let v): try c.encode(v)
        case .double(let v): try c.encode(v)
        case .string(let v): try c.encode(v)
        case .array(let v): try c.encode(v)
        case .object(let v): try c.encode(v)
        }
    }

    subscript(key: String) -> JSON? {
        get { if case .object(let o) = self { o[key] } else { nil } }
        set {
            guard case .object(var o) = self else { return }
            o[key] = newValue
            self = .object(o)
        }
    }

    var text: String { if case .string(let s) = self { s } else { "" } }
    var number: Int64 { if case .int(let n) = self { n } else { 0 } }
    var flag: Bool { if case .bool(let b) = self { b } else { false } }
    var list: [JSON] { if case .array(let a) = self { a } else { [] } }

    init(parsing text: String) throws { self = try decode(text) }
    func encoded() throws -> String { String(decoding: try JSONEncoder().encode(self), as: UTF8.self) }
}

func decode<T: Decodable>(_ text: String) throws -> T {
    // The decoder's own message can quote the text, which may be a secret.
    do { return try JSONDecoder().decode(T.self, from: Data(text.utf8)) } catch { throw Problem("Unexpected data") }
}

/// What to show the person.
struct Problem: LocalizedError, Equatable {
    var text: String
    init(_ text: String) { self.text = text }
    var errorDescription: String? { text }

    static let locked = Problem("Obscura is locked.")
    static let changed = Problem("Your master password or emergency kit was changed on another device.")

    static func ~= (pattern: Problem, error: Error) -> Bool { error as? Problem == pattern }

    /// Any error, in words that say what to do.
    static func words(for error: Error) -> String {
        if let refused = error as? ServerError { return refused.words }
        guard case Failure.Because(let reason) = error else { return error.localizedDescription }
        if reason.hasPrefix("could not decrypt") { return "Wrong password." }
        return reason.prefix(1).uppercased() + reason.dropFirst() + "."
    }
}

/// An item, edited in place. Its JSON is what Rust gave and gets back.
struct Item: Hashable, Sendable {
    var json: JSON

    init(json: JSON = .object([:])) { self.json = json }

    private func text(_ key: String) -> String { json[key]?.text ?? "" }

    var title: String { get { text("title") } set { json["title"] = .string(newValue) } }
    var folder: String { get { text("folder") } set { json["folder"] = .string(newValue) } }
    var username: String { get { text("username") } set { json["username"] = .string(newValue) } }
    var password: String { get { text("password") } set { json["password"] = .string(newValue) } }
    var notes: String { get { text("notes") } set { json["notes"] = .string(newValue) } }
    var places: [JSON] { get { json["associations"]?.list ?? [] } set { json["associations"] = .array(newValue) } }
    var totp: [JSON] { get { json["totp"]?.list ?? [] } set { json["totp"] = .array(newValue) } }
    var passkeys: [JSON] { get { json["passkeys"]?.list ?? [] } set { json["passkeys"] = .array(newValue) } }
    var fields: [JSON] { json["fields"]?.list ?? [] }
    var history: [JSON] { json["password_history"]?.list ?? [] }
}

/// How an association reads in a list.
func describe(place: JSON) -> (name: String, detail: String) {
    switch place["type"]?.text {
    case "website":
        let port = place["port"].map { ":\($0.number)" } ?? ""
        let scheme = place["insecure"]?.flag == true ? "http://" : ""
        let exact = place["scope"]?.text == "host"
        return (scheme + (place["host"]?.text ?? "") + port, exact ? "This address only" : "And the rest of its site")
    case "ios_app": return (place["bundle_id"]?.text ?? "", "iPhone app")
    case "android_app": return (place["package"]?.text ?? "", "Android app")
    default: return ("Unknown", "From a newer version")
    }
}

struct Row: Codable, Identifiable, Hashable, Sendable {
    var id: String
    var title: String
    var username: String
    var folder: String
    /// 2 belongs here, 1 needs confirming, 0 doesn't.
    var matches: Int
    var password: Bool
    var totp: Bool
    var passkey: Bool

    var name: String { title.isEmpty ? "Untitled" : title }
    var detail: String {
        !username.isEmpty ? username : passkey ? "Passkey" : totp ? "One-time code" : "No username"
    }
}

/// `count` is 0 for one that's only a suggestion.
struct Folder: Codable, Hashable, Sendable {
    var name: String
    var count: Int
}

struct Code: Codable, Hashable, Sendable {
    var code: String
    var left: Int
    var period: Int
    var issuer: String

    /// "123 456"
    var spaced: String {
        let half = code.count / 2
        return code.count < 6 ? code : code.prefix(half) + " " + code.dropFirst(half)
    }
}

struct Kit: Codable, Sendable {
    var server: String
    var account: String
    var secret_key: String
}

struct Choice: Codable, Hashable, Sendable {
    var item: String
    var title: String
    var credential_id: String
    var user_name: String
}

struct Proposal: Codable, Hashable, Sendable {
    struct Warning: Codable, Hashable, Sendable {
        var kind: String
        var site: String?

        var words: String {
            switch kind {
            case "looks_like":
                "This is not \(site ?? "the site this login is for"), but its name is similar. Sites that steal passwords do this."
            case "insecure": "This page isn't secure: others on the network can read what's typed into it."
            case "internationalised": "This name uses letters that can pass for others. It's shown in its plain form."
            case "different_signer": "This app has the right name but comes from a different developer. It may be a copy."
            case "unknown_signer": "Your device didn't say who made this app."
            default: "Check this carefully."
            }
        }
    }
    var display: String
    var warnings: [Warning]
}

struct Identity: Codable, Hashable, Sendable {
    var kind: String
    var item: String
    var place: String
    var at: String
    var user: String
    var credential: String?
    var handle: String?
}

struct Device: Codable, Identifiable, Hashable, Sendable {
    var id: String
    var name: String
    var signed_in: Double
    var last_seen: Double
    var current: Bool
}

struct Preview: Codable, Sendable {
    struct Suggestion: Codable, Sendable { var issuer: String; var account: String; var home: String?; var home_id: String? }
    struct Notice: Codable, Sendable { var entry: String; var message: String }
    var items: Int
    var passkeys: Int
    var codes: [Suggestion]
    var notices: [Notice]
}

extension Data {
    init?(base64url text: String) {
        var s = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        s += String(repeating: "=", count: (4 - s.count % 4) % 4)
        self.init(base64Encoded: s)
    }

    var base64url: String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
}
