import Foundation
import Security

enum Keys {
    /// The extension's bundle id is the app's id with the last component replaced (see project.yml targets).
    static var providerBundleID: String {
        let id = Bundle.main.bundleIdentifier ?? "org.example.sstpclient.SSTPClient"
        let parts = id.split(separator: ".").dropLast()
        return (parts + ["PacketTunnel"]).joined(separator: ".")
    }
    static let keychainService = "sstp-client.credentials"
    /// Resolved at build time from Info.plist ($(AppIdentifierPrefix)...), shared by app and extension.
    static var keychainGroup: String? { Bundle.main.object(forInfoDictionaryKey: "KeychainGroup") as? String }
}

/// Everything the extension needs except the password. Stored JSON-encoded in the VPN profile's providerConfiguration.
struct TunnelSettings: Codable, Equatable {
    var server = ""
    var username = ""
    var auth = "any"              // eap | mschapv2 | any
    var routes: [String] = []     // CIDR list for split tunnelling
    var defaultRoute = false
    var dns: [String] = []        // overrides the DNS servers offered by the server
    var dnsDomains: [String] = []
    var insecure = false
    var mtu = 1400

    static let key = "settings"
    var providerConfiguration: [String: Any] { [Self.key: (try? JSONEncoder().encode(self)) ?? Data()] }
    init() {}
    init?(providerConfiguration: [String: Any]?) {
        guard let d = providerConfiguration?[Self.key] as? Data, let s = try? JSONDecoder().decode(Self.self, from: d) else { return nil }
        self = s
    }
}

/// app -> extension messages (NETunnelProviderSession.sendProviderMessage).
enum ProviderMessage: Codable {
    case poll                       // ask for a pending OTP/MFA prompt
    case answer(String?)            // reply to it; nil cancels
    case log                        // recent diagnostic lines
}

struct ProviderReply: Codable {
    var prompt: String?
    var log: [String]?
}

/// Credentials live in the shared Keychain access group; the VPN profile only holds a persistent reference.
enum CredentialStore {
    private static func base(_ account: String) -> [String: Any] {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: Keys.keychainService,
                                kSecAttrAccount as String: account,
                                kSecUseDataProtectionKeychain as String: true]
        if let g = Keys.keychainGroup { q[kSecAttrAccessGroup as String] = g }
        return q
    }

    /// Returns the persistent reference to hand to NETunnelProviderProtocol.passwordReference.
    @discardableResult
    static func save(account: String, password: String) -> Data? {
        SecItemDelete(base(account) as CFDictionary)
        var add = base(account)
        add[kSecValueData as String] = Data(password.utf8)
        add[kSecReturnPersistentRef as String] = true
        var out: CFTypeRef?
        return SecItemAdd(add as CFDictionary, &out) == errSecSuccess ? out as? Data : nil
    }

    static func load(account: String) -> String? {
        var q = base(account)
        q[kSecReturnData as String] = true
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
        return String(data: d, encoding: .utf8)
    }

    static func exists(account: String) -> Bool { load(account: account) != nil }
}
