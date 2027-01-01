// The parts the app and the AutoFill extension share, against a real server.
// Runs on Linux or macOS: scripts/test-swift-engine.sh
import Foundation

final class MemorySecrets: Secrets, @unchecked Sendable {
    var key: String?
    var quick: QuickUnlock?
    func secretKey() throws -> String? { key }
    func keep(secretKey: String) throws { key = secretKey }
    func quickUnlock() async throws -> QuickUnlock? { quick }
    func keep(quickUnlock: QuickUnlock) throws { quick = quickUnlock }
    func forgetQuickUnlock() { quick = nil }
    func forgetEverything() { (key, quick) = (nil, nil) }
}

func check(_ ok: Bool..., what: String, line: Int = #line) {
    guard ok.allSatisfy(\.self) else {
        print("FAILED at line \(line): \(what)")
        exit(1)
    }
}

func fails(_ what: String, line: Int = #line, _ body: () async throws -> Void) async -> Error {
    do { try await body() } catch { return error }
    print("FAILED at line \(line): \(what) should have been refused")
    exit(1)
}

func folder(_ name: String) throws -> URL {
    let url = URL(fileURLWithPath: CommandLine.arguments[3]).appending(path: name)
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    return url
}

func item(_ title: String, _ password: String = "p") -> Item {
    var item = Item()
    (item.title, item.password) = (title, password)
    return item
}

let (server, invite) = (CommandLine.arguments[1], CommandLine.arguments[2])
let password = "lantern gravel mosaic otter"
let next = "velvet quarry thimble oak"

let keychain = MemorySecrets()
let phone = try folder("phone")
let app = Keeper(folder: phone, secrets: keychain)
let refused = await fails("a bad invitation") {
    _ = try await app.create(server: server, invite: "wrong", password: password, device: "Phone")
}
check((refused as? ServerError)?.code == "bad_invite" && !app.isSetUp, what: "a refused account leaves nothing")
for (bad, why) in [("password1234", "too easy"), ("correct horse battery staple", "stolen passwords")] {
    let error = await fails(bad) { _ = try await app.create(server: server, invite: invite, password: bad, device: "Phone") }
    check(Problem.words(for: error).contains(why), what: "it says why: \(Problem.words(for: error))")
}
let kit = try await app.create(server: server, invite: invite, password: password, device: "Phone")
let onDisk = try String(contentsOf: phone.appending(path: "profile.json"), encoding: .utf8)
check(!onDisk.contains(kit.secret_key), what: "the secret key stays out of the file")
print("made an account")

let id = try await app.save(nil, item("One", "hunter2"))
await app.sync()
try await check(app.unsent == 0, app.status.online, app.status.problem == nil, what: "it synced: \(app.status)")

// The extension, sharing the file and keychain.
let autofill = Keeper(folder: phone, secrets: keychain)
_ = await fails("reading while locked") { _ = try await autofill.list() }
try await check(autofill.unlockQuickly(), what: "Face ID is enough")
try await check(autofill.item(id).password == "hunter2", what: "it reads what the app saved")
let made = try await autofill.createPasskey("example.com", user: Data("user".utf8), name: "me", into: nil)
let app2 = "ios:ABCDE12345.com.example.app"
try await check(autofill.propose(id, app2)?.display == "com.example.app", what: "it offers to add the app")
try await autofill.associate(id, app2)
try await check(app.list(at: app2).first?.matches == 2, what: "the app sees that")
try await check(app.passkeys(for: "example.com", allowed: []).map(\.credential_id) == [made.credentialId], what: "and the passkey")
var edited = try await app.item(id)
edited.notes = "n"
_ = try await app.save(id, edited)
try await check(autofill.item(id).places.count == 1, autofill.item(id).notes == "n", what: "neither undoes the other")
let used = try await app.usePasskey("example.com", made.credentialId, hash: Data(count: 32))
check(used.userHandle == Data("user".utf8).base64url && used.authenticatorData[32] & 4 != 0, what: "the passkey signs")
_ = await fails("the wrong site") { _ = try await app.usePasskey("evil.net", made.credentialId, hash: Data(count: 32)) }
print("shared it with the extension")

// Both at once, many times.
try await withThrowingTaskGroup(of: Void.self) { group in
    for keeper in [app, autofill] {
        group.addTask { for n in 0..<8 { _ = try await keeper.save(nil, item("Many \(n)")); await keeper.sync() } }
    }
    try await group.waitForAll()
}
await app.sync()
try await check(app.list(search: "many").count == 16, app.unsent == 0, what: "nothing lost or doubled")
try await check(app.list(search: "conflicting").isEmpty, what: "no false conflicts")
print("synced both at once")

// Another device, with the kit.
let laptop = Keeper(folder: try folder("laptop"), secrets: MemorySecrets())
let wrong = await fails("a wrong password") {
    try await laptop.join(server: kit.server, account: kit.account, secretKey: kit.secret_key, password: "no", device: "L")
}
check(Problem.words(for: wrong) == "Wrong password.", what: "in words: \(Problem.words(for: wrong))")
try await laptop.join(server: kit.server, account: kit.account, secretKey: kit.secret_key, password: password, device: "Laptop")
try await check(laptop.list().count == 18, laptop.item(id).password == "hunter2", what: "it gets everything")
let devices = try await laptop.devices()
check(devices.count == 2 && devices.filter(\.current).map(\.name) == ["Laptop"], what: "both devices are listed")
await app.sync()
try await check(app.newcomers().map(\.name) == ["Laptop"], laptop.newcomers().isEmpty, what: "the phone says so")
print("joined another device")

// Shut out, with a new secret key, while it had something unsent.
_ = await fails("without the password") { _ = try await app.changeKeys(password: "no", replace: true) }
let kit2 = try await app.changeKeys(password: password, replace: true)!
check(kit2.secret_key != kit.secret_key && kit2.account == kit.account, what: "a new kit")
await laptop.sync()
try await check(laptop.status.problem == nil, !laptop.status.changed, what: "nothing changes until it's printed")
let kept = try await laptop.save(nil, item("Unsent"))
try await app.finishKeys()
check(keychain.key == kit2.secret_key, what: "the keychain has the new one")
_ = await fails("the extension, with the old keys") { _ = try await autofill.list() }
try await check(autofill.unlockQuickly(), autofill.item(id).password == "hunter2", what: "Face ID opens it again")
await laptop.sync()
try await check(laptop.status.changed, laptop.unsent == 1, laptop.item(id).password == "hunter2", what: "it stops, and keeps its copy")
for (secret, why) in [("", Problem.changed.text), (kit.secret_key, "Wrong password.")] {
    let error = await fails("the old kit") { _ = try await laptop.renew(password: password, secretKey: secret) }
    check(Problem.words(for: error) == why, what: "in words: \(Problem.words(for: error))")
}
await laptop.lock()
try await laptop.unlock(password: password) // still opens what it has
try await check(laptop.renew(password: password, secretKey: kit2.secret_key), what: "back, with the new kit")
await laptop.sync()
try await check(laptop.status == SyncStatus(at: laptop.status.at), laptop.unsent == 0, what: "syncing: \(laptop.status)")
await app.sync()
try await check(app.item(kept).title == "Unsent", app.list(search: "conflicting").isEmpty, what: "with what it hadn't sent")
try await app.know(app.newcomers()[0].id)
try await check(app.newcomers().isEmpty, what: "vouched for")
print("shut a device out")

// A new master password, typed on the other device's lock screen.
_ = await fails("a weak one") { _ = try await app.changeKeys(password: password, next: "password1234", replace: false) }
try await check(app.changeKeys(password: password, next: next, replace: false) == nil, what: "no new kit")
await laptop.lock()
try await laptop.unlock(password: next)
try await check(laptop.list().count == app.list().count, what: "it takes the new one")
await laptop.lock()
_ = await fails("the old one") { try await laptop.unlock(password: password) }
print("changed the password")

// Locking.
await app.lock()
_ = await fails("reading while locked") { _ = try await app.list() }
_ = await fails("a wrong password") { try await app.unlock(password: "no") }
try await app.unlock(password: next)
var old = keychain.quick!
old.at.running -= QuickUnlock.lasts
old.at.wall -= QuickUnlock.lasts
keychain.quick = old
try await check(!autofill.unlockQuickly(), keychain.quick == nil, what: "after 14 days the password is due")
let restarted = QuickUnlock(session: "", at: Moment(wall: Moment.now.wall - 3600, running: Moment.now.running + 9999))
check(!restarted.good(), what: "and after a restart")
let later = QuickUnlock(session: "", at: Moment(wall: Moment.now.wall - 9e6, running: 100))
check(!later.good(now: Moment(wall: Moment.now.wall, running: 5000)), what: "even one that has been running longer")
print("locked and unlocked")

// Importing.
let export = #"{"encrypted":false,"items":[{"type":1,"name":"Imported","login":{"username":"u","password":"p"}}]}"#
try await check(app.preview(Data(export.utf8), password: "").items == 1, what: "it reads the export")
try await check(app.importPreviewed(homes: [:]) == 1, app.list(search: "imported").count == 1, what: "it imports")
let twofas = #"{"schemaVersion":4,"services":[{"name":"Elsewhere","secret":"JBSWY3DPEHPK3PXP","otp":{"account":"x"}}]}"#
let imported = try await app.list(search: "imported")[0].id
try await check(app.preview(Data(twofas.utf8), password: "").codes.map(\.home_id) == [nil], what: "a code with no clear login")
_ = await fails("putting a code in no such item") { _ = try await app.importPreviewed(homes: [0: "00000000-0000-0000-0000-000000000000"]) }
_ = try await app.preview(Data(twofas.utf8), password: "")
try await check(app.importPreviewed(homes: [0: imported]) == 1, app.item(imported).totp.count == 1,
                app.list(search: "elsewhere").isEmpty, what: "a code goes in the login picked for it")

// Folders.
try await app.file([id, imported], in: "Work")
try await check(app.folders().first == Folder(name: "Work", count: 2), app.item(id).folder == "Work", what: "they're in it")
try await app.renameFolder("Work", to: "Shopping")
try await check(app.list().filter { $0.folder == "Shopping" }.count == 2, app.item(id).password == "hunter2", what: "renamed")
try await app.setRecipe(#"{"words":7}"#)
try await check(app.recipe().contains(#""words":7"#), app.list(search: "settings").isEmpty,
                what: "how new passwords are made, kept but not listed")
await app.sync()
let spare = try await app.save(nil, item("Spare"))
await app.sync()
try await app.delete([spare])
try await check(app.list(search: "spare").isEmpty, app.unsent == 1, what: "deleted")
await app.sync()

// New passwords for pages: only where there are none, and nothing that's saved.
let offers = Offers(keeper: app)
func offer(_ kind: String, _ site: String, _ more: [String: JSON] = [:]) async -> JSON {
    await offers.answer(.object(more.merging(["offer": .string(kind), "site": .string(site)]) { $1 })).answer
}
let (shop, cafe) = ("https://www.shop.example", "https://cafe.example:8443")
let first = await offer("ask", shop)
check(first["value"]?["offer"] == .bool(true), what: "nothing saved there yet: \(first)")
let choice = await offer("make", shop, ["most": .int(12)])
check(choice["value"]?["password"]?.text.count == 12, choice["value"]?["phrase"] == .null, what: "within the page's limit: \(choice)")
let stored = await offer("use", shop, ["password": .string("made-in-safari"), "username": .string("me")])
let shopId = stored["value"]?["id"]?.text ?? ""
let shopItem = try await app.item(shopId)
check(shopItem.title == "shop.example", shopItem.username == "me", shopItem.password == "made-in-safari", what: "saved: \(stored)")
let (then, ours) = (await offer("ask", shop), await offer("ask", shop, ["id": .string(shopId)]))
check(then["value"]?["offer"] == .bool(false), ours["value"]?["offer"] == .bool(true), what: "only the page that made it may go on")
_ = await offer("use", shop, ["id": .string(shopId), "password": .string("another-in-safari")])
_ = await offer("named", shop, ["id": .string(shopId), "username": .string("you")])
let after = try await app.item(shopId)
check(after.password == "another-in-safari", after.username == "you", what: "changed its mind")
for (why, answer) in [
    ("a second login for a site", await offer("use", shop, ["password": .string("sneaky-password")])),
    ("a login of someone else's", await offer("use", shop, ["id": .string(id), "password": .string("sneaky-password")])),
    ("a place that isn't a site", await offer("use", "file:///etc", ["password": .string("sneaky-password")])),
    ("a short one", await offer("use", cafe, ["password": .string("short")])),
    ("anything else", await offer("get", shop, ["id": .string(id)])),
] { check(answer["value"] == nil && answer["error"] != nil, what: "\(why) is refused: \(answer)") }
_ = await offer("named", cafe, ["id": .string(shopId), "username": .string("sneaky")])
await offers.forget()
_ = await offer("named", shop, ["id": .string(shopId), "username": .string("sneaky")])
try await check(app.item(shopId).username == "you", what: "not from another site, nor after locking")
let shut = Offers(keeper: Keeper(folder: phone, secrets: keychain))
let (asked, pressed) = (await shut.answer(.object(["offer": .string("ask")])).answer, await shut.answer(.object(["offer": .string("make")])).answer)
check(asked["value"]?["offer"]?.text == "locked", pressed["error"]?.text == "locked", what: "locked")
print("made passwords for pages")

#if os(macOS)
// The way from Safari to the app.
import CryptoKit
let key = SymmetricKey(size: .bits256)
let hall = URL(fileURLWithPath: "/tmp/obscura-door-\(getpid())")
try FileManager.default.createDirectory(at: hall, withIntermediateDirectories: true)
func knock(_ text: String, _ key: SymmetricKey) -> String? {
    (try? Door.ask(Data(text.utf8), in: hall, key: key, seconds: 3)).map { String(decoding: $0, as: UTF8.self) }
}
check(knock("anyone?", key) == nil, what: "no one's in")
let porter = try DoorKeeper(in: hall, key: key) { Data("heard ".utf8) + $0 }
check(knock("hello", key) == "heard hello", what: "an answer")
check(knock("hello", SymmetricKey(size: .bits256)) == nil, what: "not to someone without the key")
let big = String(repeating: "x", count: Door.limit)
check(knock(big, key) == nil && knock("still there?", key) == "heard still there?", what: "too much is refused, and does no harm")
let forged = Door.note(Data("yes".utf8), nonce: Data(count: 32), from: .asker, key: key)
check((try? Door.read(JSONEncoder().encode(forged), from: .app, key: key)) == nil, what: "a question isn't an answer")
porter.close()
try? FileManager.default.removeItem(at: hall)
print("heard from Safari")
#endif

await app.sync()
_ = try await app.save(nil, item("Later"))

// Several at once, as when the app is opened while a sync is under way.
let stuck = Task.detached {
    try await Task.sleep(for: .seconds(60))
    print("FAILED: syncing several times at once got stuck")
    exit(1)
}
for _ in 0..<50 {
    await withTaskGroup(of: Void.self) { group in
        for _ in 0..<4 { group.addTask { await app.sync() } }
    }
}
stuck.cancel()
print("synced several times at once")
_ = try await app.save(nil, item("Later still"))

// No server.
kill(pid_t(CommandLine.arguments[4])!, SIGTERM)
try await Task.sleep(for: .seconds(1))
await app.sync()
try await check(!app.status.online, app.status.problem == nil, app.unsent == 1, what: "offline, with a change waiting")
try await check(app.item(id).password == "hunter2", what: "and still working")

_ = await fails("forgetting without the password") { try await app.forget(password: "no") }
try await app.forget(password: next)
check(!app.isSetUp && keychain.key == nil, what: "forgotten")
_ = await fails("the extension carrying on") { _ = try await autofill.list() }
print("all passed")
