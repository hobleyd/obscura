import Foundation

/// Where secrets are kept: the keychain, or memory in tests.
protocol Secrets: Sendable {
    func secretKey() throws -> String?
    func keep(secretKey: String) throws
    /// Asks for Face ID. Nil if there's nothing to unlock with.
    func quickUnlock() async throws -> QuickUnlock?
    func keep(quickUnlock: QuickUnlock) throws
    func forgetQuickUnlock()
    func forgetEverything()
}

/// The unlocked keys, kept behind Face ID until the password is due again.
struct QuickUnlock: Codable, Sendable {
    static let lasts: Double = 14 * 24 * 3600

    var session: String
    var at = Moment.now

    /// Good for 14 days since the password was typed, and until a restart.
    func good(now: Moment = .now) -> Bool {
        let ran = now.running - at.running
        // After a restart, or a change to the clock, the two disagree.
        return ran >= 0 && ran < Self.lasts && abs(now.wall - at.wall - ran) < 60
    }
}

struct Moment: Codable, Sendable {
    var wall: Double
    /// Since the last restart, sleep included.
    var running: Double

    static var now: Moment {
        var t = timespec()
        clock_gettime(CLOCK_MONOTONIC, &t)
        return Moment(wall: Date().timeIntervalSince1970, running: Double(t.tv_sec) + Double(t.tv_nsec) / 1e9)
    }
}

struct SyncStatus: Equatable, Sendable {
    var online = true
    /// When the server last answered.
    var at: Date?
    var problem: String?
    var conflict = false
}

/// The vault on this device. The app and the AutoFill extension each have one,
/// over the same file: a change is made to what the file holds now, under a
/// lock, so neither undoes the other's.
actor Keeper {
    private let file: URL
    private let lockFile: URL
    private let secrets: any Secrets
    private var vault: Vault?
    /// The file as last read or written here.
    private var seen: Data?
    private(set) var status = SyncStatus()
    private var syncing: Task<Void, Never>?

    init(folder: URL, secrets: any Secrets) {
        file = folder.appending(path: "profile.json")
        lockFile = folder.appending(path: "lock")
        self.secrets = secrets
    }

    nonisolated var isSetUp: Bool { FileManager.default.fileExists(atPath: file.path) }
    var isUnlocked: Bool { vault != nil }

    // ---- the file ----

    /// Never held across an `await`: iOS kills an app suspended while holding
    /// a lock that others share.
    private func locked<T>(_ body: () throws -> T) throws -> T {
        let handle = open(lockFile.path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard handle >= 0 else { throw Problem("Obscura can't use its storage.") }
        defer { close(handle) }
        guard flock(handle, LOCK_EX) == 0 else { throw Problem("Obscura can't use its storage.") }
        return try body()
    }

    private func write(_ vault: Vault) throws {
        let data = Data(try vault.parts().profile.utf8)
        #if os(iOS)
        try data.write(to: file, options: [.atomic, .completeFileProtection])
        var file = file
        var values = URLResourceValues()
        // A copy in a backup would only be out of date; the server has it all.
        values.isExcludedFromBackup = true
        try file.setResourceValues(values)
        #else
        try data.write(to: file, options: .atomic)
        #endif
        seen = data
    }

    /// Takes up what the other process wrote. True if it had.
    @discardableResult
    private func refresh() throws -> Bool {
        guard let vault else { throw Problem.locked }
        guard isSetUp else {
            lock()
            throw Problem.locked
        }
        let data = try Data(contentsOf: file)
        if data == seen { return false }
        guard let secret = try secrets.secretKey() else { throw Problem("The secret key is missing from the keychain.") }
        self.vault = try Vault.resume(profile: String(decoding: data, as: UTF8.self), secretKey: secret, session: vault.session())
        seen = data
        return true
    }

    /// Changes the vault and saves it. `others` is whether the other process
    /// had changed it since this one last looked.
    private func change<T>(_ body: (Vault, _ others: Bool) throws -> T) throws -> T {
        try locked {
            let others = try refresh()
            guard let vault else { throw Problem.locked }
            do {
                let result = try body(vault, others)
                try write(vault)
                return result
            } catch {
                // Go back to what's saved, in case it was half done.
                seen = nil
                try refresh()
                throw error
            }
        }
    }

    private func read<T>(_ body: (Vault) throws -> T) throws -> T {
        _ = try locked { try refresh() }
        guard let vault else { throw Problem.locked }
        return try body(vault)
    }

    private var now: UInt64 { UInt64(Date().timeIntervalSince1970) }

    // ---- setting up ----

    func create(server: String, invite: String, password: String, device: String) async throws -> Kit {
        guard !isSetUp else { throw Problem("This device is already set up.") }
        let server = try origin(server: server)
        let made = try Vault.create(server: server, invite: invite, password: password, device: device)
        _ = try await Server.send("POST", server, "/register", body: made.register())
        try adopt(made)
        return try decode(made.kit())
    }

    func join(server: String, account: String, secretKey: String, password: String, device: String) async throws {
        guard !isSetUp else { throw Problem("This device is already set up.") }
        let server = try origin(server: server)
        let record = try await Server.send("GET", server, "/accounts/\(try checkId(id: account))")
        let join = try Join(server: server, record: record, secretKey: secretKey, password: password, device: device)
        let challenge = try await Server.send("POST", server, "/challenge", body: join.challenge())
        let token = try await Self.token(server, join.signIn(challenge: challenge))
        let vaults = try await Server.send("GET", server, "/vaults", token: token)
        let joined = try join.finish(vaults: vaults, token: token)
        _ = try joined.apply(contents: await Server.send("GET", server, "/vaults/\(joined.vault())?since=0", token: token))
        try adopt(joined)
    }

    private static func token(_ server: String, _ answer: String) async throws -> String {
        let session = try JSON(parsing: await Server.send("POST", server, "/sign-in", body: answer))
        return session["token"]?.text ?? ""
    }

    private func adopt(_ new: Vault) throws {
        try secrets.keep(secretKey: new.parts().secretKey)
        try locked { try write(new) }
        opened(new)
        status = SyncStatus(at: Date())
    }

    // ---- unlocking ----

    private func opened(_ vault: Vault) {
        self.vault = vault
        // Without Face ID set up there's nothing to keep it behind.
        try? secrets.keep(quickUnlock: QuickUnlock(session: vault.session()))
    }

    private func stored() throws -> (Data, String, String) {
        guard isSetUp, let secret = try secrets.secretKey() else { throw Problem("Set up Obscura in the app first.") }
        let data = try locked { try Data(contentsOf: file) }
        return (data, String(decoding: data, as: UTF8.self), secret)
    }

    func unlock(password: String) throws {
        let (data, profile, secret) = try stored()
        let vault = try Vault.unlock(profile: profile, secretKey: secret, password: password)
        seen = data
        opened(vault)
    }

    /// False if the password is needed instead.
    func unlockQuickly() async throws -> Bool {
        guard isSetUp, let quick = try await secrets.quickUnlock() else { return false }
        guard quick.good() else {
            secrets.forgetQuickUnlock()
            return false
        }
        let (data, profile, secret) = try stored()
        vault = try Vault.resume(profile: profile, secretKey: secret, session: quick.session)
        seen = data
        return true
    }

    func lock() {
        vault = nil
        seen = nil
    }

    func checkPassword(_ password: String) throws {
        guard let vault else { throw Problem.locked }
        guard vault.checkPassword(password: password) else { throw Problem("Wrong password.") }
    }

    /// After the password again.
    func kit(password: String) throws -> Kit {
        try checkPassword(password)
        return try read { try decode($0.kit()) }
    }

    /// Removes the account from this device. The server's copy is untouched.
    func forget(password: String) throws {
        try checkPassword(password)
        lock()
        try locked { try FileManager.default.removeItem(at: file) }
        secrets.forgetEverything()
    }

    // ---- items ----

    var unsent: Int { Int(vault?.unsent() ?? 0) }

    func list(at place: String = "", search: String = "") throws -> [Row] {
        try read { try decode($0.list(at: place, search: search)) }
    }

    func item(_ id: String) throws -> Item { Item(json: try read { try decode($0.get(id: id)) }) }
    func codes(_ id: String) throws -> [Code] { try read { try decode($0.codes(id: id, now: now)) } }
    func identities() throws -> [Identity] { try read { try decode($0.identities()) } }

    func save(_ id: String?, _ item: Item) throws -> String {
        try change { vault, _ in try vault.save(id: id, item: item.json.encoded(), now: now) }
    }

    func delete(_ id: String) throws { try change { vault, _ in try vault.delete(id: id) } }

    func isFor(_ id: String, _ place: String) throws -> Bool { try read { try $0.isFor(id: id, at: place) } }

    func propose(_ id: String, _ place: String) throws -> Proposal? {
        try read { try $0.propose(id: id, at: place).map(decode) }
    }

    func associate(_ id: String, _ place: String) throws {
        try change { vault, _ in try vault.associate(id: id, at: place, now: now) }
    }

    func preview(_ file: Data, password: String) throws -> Preview {
        try read { try decode($0.preview(file: file, password: password)) }
    }

    /// `homes`: for a code's place in the preview, the item to put it in.
    func importPreviewed(homes: [Int: String]) throws -> Int {
        let json = String(decoding: try JSONEncoder().encode(Dictionary(uniqueKeysWithValues: homes.map { (String($0), $1) })), as: UTF8.self)
        return try change { vault, others in
            // What was read from the file went with the older copy.
            if others { throw Problem("The vault changed meanwhile. Choose the file again.") }
            return Int(try vault.import(homes: json, now: now))
        }
    }

    // ---- passkeys ----

    // The system has checked that the page or app may use `site`. Everyone
    // who gets here has just used Face ID or the password: hence `verified`.

    func passkeys(for site: String, allowed: [Data]) throws -> [Choice] {
        try read { try decode($0.passkeys(rpId: site, allowed: allowed.map(\.base64url))) }
    }

    func usePasskey(_ site: String, _ credential: String, hash: Data) throws -> Assertion {
        try read { try $0.usePasskey(rpId: site, credential: credential, hash: hash, verified: true) }
    }

    func createPasskey(_ site: String, user: Data, name: String, into item: String?) throws -> NewCredential {
        let request = PasskeyRequest(rpId: site, userId: user.base64url, userName: name)
        return try change { vault, _ in
            try vault.createPasskey(request: request, into: item, verified: true, now: now)
        }
    }

    // ---- the server ----

    private func authorised(_ method: String, _ path: String, body: String? = nil) async throws -> String {
        let (server, token) = try read { (try decode($0.kit()) as Kit).server(and: $0.token()) }
        if let token {
            do {
                return try await Server.send(method, server, path, body: body, token: token)
            } catch let e as ServerError where e.status == 401 {}
        }
        // The session has run out, or this device was signed out.
        let challenge = try await Server.send("POST", server, "/challenge", body: read { $0.challenge() })
        let fresh = try await Self.token(server, read { try $0.signIn(challenge: challenge) })
        try change { vault, _ in vault.setToken(token: fresh) }
        return try await Server.send(method, server, path, body: body, token: fresh)
    }

    func devices() async throws -> [Device] { try decode(await authorised("GET", "/devices")) }
    func signOut(_ device: String) async throws { _ = try await authorised("DELETE", "/devices/\(try checkId(id: device))") }

    /// One at a time; a second caller waits for the first and then goes again,
    /// in case its change came too late.
    func sync() async {
        while let running = syncing { await running.value }
        guard vault != nil else { return }
        let task = Task { await syncOnce() }
        syncing = task
        await task.value
        syncing = nil
    }

    private func syncOnce() async {
        var next = SyncStatus(at: status.at)
        do {
            var settled = false
            for _ in 0..<6 where !settled {
                let (id, version) = try read { ($0.vault(), $0.version()) }
                let contents = try await authorised("GET", "/vaults/\(id)?since=\(version)")
                next.at = Date()
                let commit: String?? = try change { vault, _ in
                    // The other process synced meanwhile: this answer is stale.
                    guard vault.version() == version else { return nil }
                    if try vault.apply(contents: contents) > 0 { next.conflict = true }
                    return .some(try vault.commit())
                }
                guard let commit else { continue }
                guard let commit else { break }
                do {
                    _ = try await authorised("POST", "/vaults/\(id)/commits", body: commit)
                } catch let e as ServerError where e.status == 409 {
                    continue // another device got in first
                }
                settled = try change { vault, others in
                    // Reloaded since: `apply` will find it already there.
                    if others { return false }
                    try vault.committed()
                    return true
                }
            }
        } catch {
            guard vault != nil else { return }
            let offline = (error as? ServerError)?.offline ?? false
            next.online = !offline
            next.problem = offline ? nil : Problem.words(for: error)
        }
        status = next
    }
}

private extension Kit {
    func server(and token: String?) -> (String, String?) { (server, token) }
}
