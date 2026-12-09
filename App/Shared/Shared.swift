import Foundation
import Security

enum Keys {
    static let providerBundleID = "org.example.sstpclient.PacketTunnel"   // keep in sync with project.yml
    static let keychainService = "org.example.sstpclient.credentials"
}

/// Credentials live in the Keychain (shared access group); only the account name is in the VPN configuration.
enum CredentialStore {
    static func save(account: String, password: String) {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: Keys.keychainService,
                                kSecAttrAccount as String: account]
        SecItemDelete(q as CFDictionary)
        var add = q
        add[kSecValueData as String] = Data(password.utf8)
        SecItemAdd(add as CFDictionary, nil)
    }

    static func load(account: String) -> String? {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: Keys.keychainService,
                                kSecAttrAccount as String: account,
                                kSecReturnData as String: true]
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
        return String(data: d, encoding: .utf8)
    }
}
