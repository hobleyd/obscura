import Foundation
import LocalAuthentication
import Security

/// Shared by the app and its AutoFill extension through their app group.
/// Nothing here leaves the device, not even in a backup.
struct Keychain: Secrets {
    static let group = Bundle.main.object(forInfoDictionaryKey: "ObscuraGroup") as! String

    static var folder: URL {
        #if os(macOS)
        // It isn't always there the first time.
        let folder = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)!.appending(path: "Vault")
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        return folder
        #else
        return FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)!
        #endif
    }

    private func query(_ name: String) -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword, kSecAttrService: "obscura", kSecAttrAccount: name,
            kSecAttrAccessGroup: Self.group, kSecUseDataProtectionKeychain: true,
        ]
    }

    private func put(_ name: String, _ value: Data, _ protection: [CFString: Any]) throws {
        SecItemDelete(query(name) as CFDictionary)
        let item = query(name).merging(protection) { $1 }.merging([kSecValueData: value]) { $1 }
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw Problem("The keychain refused to save (\(status)).") }
    }

    private func take(_ name: String, _ context: LAContext) -> (OSStatus, Data?) {
        let ask = query(name).merging([kSecReturnData: true, kSecUseAuthenticationContext: context]) { $1 }
        var found: CFTypeRef?
        let status = SecItemCopyMatching(ask as CFDictionary, &found)
        return (status, found as? Data)
    }

    func secretKey() throws -> String? {
        let (status, data) = take("secret-key", LAContext())
        if status == errSecItemNotFound { return nil }
        guard let data else { throw Problem("The keychain can't be read (\(status)).") }
        return String(decoding: data, as: UTF8.self)
    }

    func keep(secretKey: String) throws {
        try put("secret-key", Data(secretKey.utf8), [kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly])
    }

    func quickUnlock() async throws -> QuickUnlock? {
        let context = LAContext()
        context.interactionNotAllowed = true
        // Whether there is one, before bothering anyone.
        guard take("quick-unlock", context).0 != errSecItemNotFound else { return nil }
        let asking = LAContext()
        asking.localizedFallbackTitle = ""
        asking.localizedCancelTitle = "Use master password"
        var early = 0
        while true {
            do {
                guard try await asking.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Unlock your passwords")
                else { return nil }
                break
            } catch let error as LAError where error.code == .notInteractive && early < 8 {
                // AutoFill's screen has only just been put up.
                early += 1
                try await Task.sleep(for: .milliseconds(250))
            } catch let error as LAError {
                guard let problem = problem(with: error) else { return nil }
                throw problem
            }
        }
        guard let data = take("quick-unlock", asking).1 else { return nil }
        return try? JSONDecoder().decode(QuickUnlock.self, from: data)
    }

    /// Nil if the person would just rather type.
    private func problem(with error: LAError) -> Problem? {
        switch error.code {
        case .userCancel, .userFallback, .appCancel, .systemCancel: nil
        case .biometryLockout: Problem("\(biometry) is locked. Use your master password.")
        case .biometryNotAvailable, .biometryNotEnrolled: Problem("\(biometry) is off for Obscura. Use your master password.")
        default: Problem("\(biometry) didn't work (\(error.code.rawValue)). Try again, or use your master password.")
        }
    }

    /// Readable only with a face or finger enrolled now: adding another makes
    /// it unreadable for good, and the password is asked for.
    func keep(quickUnlock: QuickUnlock) throws {
        #if targetEnvironment(simulator)
        let when = kSecAttrAccessibleWhenUnlockedThisDeviceOnly // it has no passcode
        #else
        let when = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        #endif
        forgetQuickUnlock()
        guard LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
            let access = SecAccessControlCreateWithFlags(nil, when, .biometryCurrentSet, nil)
        else { throw Problem("\(biometry) isn't set up.") }
        try put("quick-unlock", JSONEncoder().encode(quickUnlock), [kSecAttrAccessControl: access])
    }

    func forgetQuickUnlock() { SecItemDelete(query("quick-unlock") as CFDictionary) }

    func forgetEverything() {
        forgetQuickUnlock()
        SecItemDelete(query("secret-key") as CFDictionary)
    }
}

#if OBSCURA_TEST
/// For scripts/test-mac.sh: macOS lets only an app signed by a developer use
/// the keychain and the AutoFill extension. Never in an app that's installed.
final class TestSecrets: Secrets, @unchecked Sendable {
    private let lock = NSLock()
    private var key: String?

    static let folder: URL = {
        let folder = URL.applicationSupportDirectory.appending(path: "Test \(ProcessInfo.processInfo.processIdentifier)")
        try! FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return folder
    }()

    func secretKey() throws -> String? { lock.withLock { key } }
    func keep(secretKey: String) throws { lock.withLock { key = secretKey } }
    func quickUnlock() async throws -> QuickUnlock? { nil }
    func keep(quickUnlock: QuickUnlock) throws {}
    func forgetQuickUnlock() {}
    func forgetEverything() { lock.withLock { key = nil } }
}
#endif
