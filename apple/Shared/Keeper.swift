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
    /// The keys were changed on another device: `renew`.
    var changed = false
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
    /// New keys waiting for their kit to be printed, and the password for them.
    private var planned: (plan: String, password: String, secretKey: String)?
    /// The keys are being changed, which a sync would upset.
    private var changing = false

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
        #else
        try data.write(to: file, options: .atomic)
        #endif
        #if canImport(Darwin)
        var file = file
        var values = URLResourceValues()
        // A copy in a backup would only be out of date; the server has it all.
        values.isExcludedFromBackup = true
        try file.setResourceValues(values)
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
        do {
            self.vault = try Vault.resume(profile: String(decoding: data, as: UTF8.self), secretKey: secret, session: vault.session())
        } catch {
            // The other process changed the keys: these open nothing now.
            lock()
            throw Problem.locked
        }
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
        let made = try Vault.create(
            server: server, invite: invite, password: password, breaches: try await Self.breaches(password), device: device)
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

    /// What's known of a new master password from lists of stolen ones. Rust
    /// refuses a weak one first, reads the answer, and won't go on without it.
    private static func breaches(_ password: String) async throws -> String {
        await Server.breaches(try breachQuery(password: password))
    }

    /// `instead` is what the file must still hold, if this replaces it.
    private func adopt(_ new: Vault, instead old: Data? = nil) throws {
        try locked {
            if let old, try Data(contentsOf: file) != old { throw Problem("The vault changed meanwhile. Try again.") }
            try secrets.keep(secretKey: new.parts().secretKey)
            try write(new)
        }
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

    func unlock(password: String) async throws {
        let (data, profile, secret) = try stored()
        do {
            let vault = try Vault.unlock(profile: profile, secretKey: secret, password: password)
            seen = data
            opened(vault)
        } catch {
            // Wrong, or right but changed on another device since this one looked.
            do {
                guard try await renew(password: password, patience: 4) else { throw error }
            } catch is ServerError {
                throw error
            }
        }
    }

    // ---- new keys ----

    /// Catches up with keys changed on another device; `secretKey` is empty
    /// unless there's a new kit. False if they haven't changed.
    func renew(password: String, secretKey: String = "", patience: Double = 15) async throws -> Bool {
        let (data, profile, secret) = try stored()
        let known = try JSON(parsing: profile)
        let server = known["server"]?.text ?? ""
        let account = try checkId(id: known["record"]?["account"]?.text ?? "")
        let record = try await Server.send("GET", server, "/accounts/\(account)", patience: patience)
        if try sameRecord(profile: profile, record: record) { return false }
        let join: Join
        do {
            join = try Join.renew(profile: profile, secretKey: secret, record: record, newSecretKey: secretKey, password: password)
        } catch {
            throw secretKey.isEmpty ? Problem.changed : error
        }
        let challenge = try await Server.send("POST", server, "/challenge", body: join.challenge())
        let token = try await Self.token(server, join.signIn(challenge: challenge))
        let joined = try join.finish(vaults: await Server.send("GET", server, "/vaults", token: token), token: token)
        _ = try joined.apply(contents: await Server.send("GET", server, "/vaults/\(joined.vault())?since=0", token: token))
        try adopt(joined, instead: data)
        return true
    }

    /// Makes new keys: for a new master password, or to shut out other devices.
    /// With a new secret key nothing changes until `finishKeys`: gives its kit.
    func changeKeys(password: String, next: String? = nil, replace: Bool) async throws -> Kit? {
        try checkPassword(password)
        let wanted = next ?? password
        let breaches = wanted == password ? "" : try await Self.breaches(wanted)
        let plan = try read { try $0.plan(current: password, new: wanted, breaches: breaches, newSecretKey: replace) }
        let kit: Kit = try read { try decode($0.plannedKit(plan: plan)) }
        planned = (plan, wanted, replace ? kit.secret_key : "")
        if replace { return kit }
        try await finishKeys()
        return nil
    }

    func finishKeys() async throws {
        guard let (plan, password, secretKey) = planned else {
            throw Problem("Obscura locked meanwhile, so nothing was changed. Start again, and throw away the kit you just printed.")
        }
        guard !changing else { return }
        var tries = 0
        while true {
            await sync()
            guard status.online else { throw ServerError(status: 0, code: "unreachable") }
            if status.changed { throw Problem.changed }
            if let problem = status.problem { throw Problem(problem) }
            changing = true
            defer { changing = false }
            let server = try read { (try decode($0.kit()) as Kit).server }
            let challenge = try await Server.send("POST", server, "/challenge", body: read { $0.challenge() })
            do {
                _ = try await authorised("PUT", "/account", body: read { try $0.rotate(plan: plan, challenge: challenge) })
                break
            } catch let e as ServerError where e.status == 409 && tries < 5 {
                tries += 1 // another device got in first
            }
        }
        planned = nil
        do {
            try change { vault, _ in
                try vault.rotated()
                try secrets.keep(secretKey: vault.parts().secretKey)
            }
            if let vault { opened(vault) }
        } catch {
            // It's done, though, so this device can come back like any other. If
            // it locked meanwhile, that's when it's next unlocked.
            guard vault != nil else { throw Problem.locked }
            guard try await renew(password: password, secretKey: secretKey) else { throw error }
        }
    }

    /// Devices that have signed in and not been vouched for.
    func newcomers() throws -> [Device] { try read { try decode($0.newDevices()) } }
    func know(_ device: String) throws { try change { vault, _ in try vault.knowDevice(id: device) } }

    /// False if the password is needed instead.
    func unlockQuickly() async throws -> Bool {
        guard isSetUp, let quick = try await secrets.quickUnlock() else { return false }
        guard quick.good() else {
            secrets.forgetQuickUnlock()
            return false
        }
        let (data, profile, secret) = try stored()
        guard let resumed = try? Vault.resume(profile: profile, secretKey: secret, session: quick.session) else {
            secrets.forgetQuickUnlock() // from before the keys changed
            return false
        }
        vault = resumed
        seen = data
        return true
    }

    func lock() {
        vault = nil
        seen = nil
        planned = nil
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

    /// How new passwords are made, on every device.
    func recipe() throws -> String { try read { try $0.recipe() } }

    func setRecipe(_ recipe: String) throws {
        try change { vault, _ in try vault.setRecipe(recipe: recipe, now: now) }
    }

    func folders() throws -> [Folder] { try read { try decode($0.folders()) } }

    /// An empty `folder` takes them out of theirs.
    func file(_ ids: [String], in folder: String) throws {
        let list = String(decoding: try JSONEncoder().encode(ids), as: UTF8.self)
        try change { vault, _ in try vault.file(ids: list, folder: folder, now: now) }
    }

    /// An empty `to` takes the folder away and keeps what was in it.
    func renameFolder(_ from: String, to: String) throws {
        try change { vault, _ in try vault.renameFolder(from: from, to: to, now: now) }
    }

    func delete(_ ids: [String]) throws {
        let list = String(decoding: try JSONEncoder().encode(ids), as: UTF8.self)
        try change { vault, _ in try vault.delete(ids: list) }
    }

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
        let fresh: String
        do {
            fresh = try await Self.token(server, read { try $0.signIn(challenge: challenge) })
        } catch let e as ServerError where e.code == "sign_in_failed" {
            let account = try read { (try decode($0.kit()) as Kit).account }
            let record = try await Server.send("GET", server, "/accounts/\(checkId(id: account))")
            throw try read { try $0.isCurrent(record: record) } ? e : Problem.changed
        }
        try change { vault, _ in vault.setToken(token: fresh) }
        return try await Server.send(method, server, path, body: body, token: fresh)
    }

    func devices() async throws -> [Device] { try decode(await authorised("GET", "/devices")) }

    /// One at a time; a second caller waits for the first and then goes again,
    /// in case its change came too late.
    func sync() async {
        while let running = syncing { await running.value }
        guard vault != nil, !changing else { return }
        // Cleared by the task itself: waiting for one that's over doesn't give
        // way, so a second caller would go round forever and hold everything up.
        let task = Task {
            await syncOnce()
            syncing = nil
        }
        syncing = task
        await task.value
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
            let devices = try await authorised("GET", "/devices")
            _ = try change { vault, _ in try vault.sawDevices(devices: devices) }
        } catch Problem.changed {
            next.changed = true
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
