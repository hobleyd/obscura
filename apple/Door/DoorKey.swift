import CryptoKit
import Foundation
import Security

/// What the app and its Safari extension share, and nothing else does: a folder
/// and a place in the keychain. The extension can't open those with the vault.
enum DoorKey {
    static let group = Bundle.main.object(forInfoDictionaryKey: "ObscuraDoor") as? String ?? ""

    static var folder: URL? { FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) }

    /// There while the app has an account, for when it isn't running.
    static var marker: URL? { folder?.appending(path: "ready") }

    private static var query: [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword, kSecAttrService: "obscura-door", kSecAttrAccount: "key",
            kSecAttrAccessGroup: group, kSecUseDataProtectionKeychain: true,
        ]
    }

    /// A new one each time the app starts.
    static func make() -> SymmetricKey? {
        let key = SymmetricKey(size: .bits256)
        SecItemDelete(query as CFDictionary)
        let item = query.merging([
            kSecValueData: key.withUnsafeBytes { Data($0) }, kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]) { $1 }
        return SecItemAdd(item as CFDictionary, nil) == errSecSuccess ? key : nil
    }

    static func find() -> SymmetricKey? {
        var found: CFTypeRef?
        guard SecItemCopyMatching(query.merging([kSecReturnData: true]) { $1 } as CFDictionary, &found) == errSecSuccess,
            let data = found as? Data
        else { return nil }
        return SymmetricKey(data: data)
    }
}
