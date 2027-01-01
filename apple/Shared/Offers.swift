import Foundation

/// New passwords, for the icon that the Safari extension puts in pages. As in
/// extension/src/background.js: a page can learn whether there's a login for its
/// own site and add one if there isn't. Nothing here gives it anything saved.
actor Offers {
    private let keeper: Keeper
    /// The logins made this way since it was unlocked, and for which site: the
    /// only ones a page can change.
    private var made: [String: String] = [:]

    init(keeper: Keeper) { self.keeper = keeper }

    func forget() { made = [:] }

    /// `changed` is whether there's something new to show and send.
    func answer(_ ask: JSON) async -> (answer: JSON, changed: Bool) {
        let (kind, site) = (ask["offer"]?.text ?? "", ask["site"]?.text ?? "")
        guard await keeper.isUnlocked else {
            return (kind == "ask" ? .value(.object(["offer": .string("locked")])) : .error("locked"), false)
        }
        do {
            guard let url = URL(string: site), ["http", "https"].contains(url.scheme), let host = url.host() else {
                throw Problem("Unexpected data")
            }
            switch kind {
            case "ask":
                let ours = made[ask["id"]?.text ?? ""] == site
                let offer = try await ours ? true : !saved(site)
                return (.value(.object(["offer": .bool(offer)])), false)
            case "make": return (.value(try await make(most: ask["most"])), false)
            case "use":
                let id = try await use(ask, site: site, host: host)
                return (.value(.object(["id": .string(id)])), true)
            case "named": return (.value(.null), try await name(ask, site: site))
            default: throw Problem("Unexpected data")
            }
        } catch Problem.locked {
            return (.error("locked"), false)
        } catch {
            return (.error(Problem.words(for: error)), false)
        }
    }

    private func saved(_ site: String) async throws -> Bool {
        try await keeper.list(at: site).contains { $0.matches == 2 && $0.password }
    }

    /// `most` is the longest the page takes.
    private func make(most: JSON?) async throws -> JSON {
        var wanted = try JSON(parsing: await keeper.recipe())
        var longest = Int64.max
        if case .int(let most)? = most {
            longest = max(most, 0)
            wanted["length"] = .int(min(wanted["length"]?.number ?? 20, longest))
        }
        let text = try wanted.encoded()
        let phrase = try generate(recipe: text, phrase: true)
        return .object([
            "password": .string(try generate(recipe: text, phrase: false)),
            "phrase": phrase.utf16.count > longest ? .null : .string(phrase),
        ])
    }

    private func use(_ ask: JSON, site: String, host: String) async throws -> String {
        let password = ask["password"]?.text ?? ""
        guard (8...200).contains(password.utf16.count) else { throw Problem("Unexpected data") }
        let known = ask["id"]?.text ?? ""
        var item = Item()
        let again = made[known] == site
        if again {
            item = try await keeper.item(known)
        } else {
            guard try await !saved(site) else { throw Problem("There's a login for this site already.") }
            item.title = host.hasPrefix("www.") ? String(host.dropFirst(4)) : host
            item.username = String((ask["username"]?.text ?? "").prefix(300))
            item.places = [try JSON(parsing: website(address: site, exact: false))]
        }
        item.password = password
        let id = try await keeper.save(again ? known : nil, item)
        made[id] = site
        return id
    }

    /// The username may have been typed, or changed, since.
    private func name(_ ask: JSON, site: String) async throws -> Bool {
        let (id, username) = (ask["id"]?.text ?? "", String((ask["username"]?.text ?? "").prefix(300)))
        guard made[id] == site, !username.isEmpty else { return false }
        var item = try await keeper.item(id)
        guard item.username != username else { return false }
        item.username = username
        _ = try await keeper.save(id, item)
        return true
    }
}

private extension JSON {
    static func value(_ v: JSON) -> JSON { .object(["value": v]) }
    static func error(_ words: String) -> JSON { .object(["error": .string(words)]) }
}
