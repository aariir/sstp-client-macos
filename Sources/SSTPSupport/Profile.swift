import Foundation
import Security
import SSTPKit

public struct Profile: Codable, Equatable, Identifiable {
    public enum Auth: String, Codable, CaseIterable { case any, eap, mschapv2 }

    public var id = UUID()
    public var name = ""
    public var server = ""
    public var port = 443
    public var username = ""
    public var auth = Auth.eap
    public var defaultRoute = false
    public var routes: [String] = []
    public var dns: [String] = []
    public var dnsDomains: [String] = []
    public var mtu = 1400
    public var autoReconnect = true
    /// Optional SHA-256 (hex) of the server's leaf certificate; empty = validate against the system/login-keychain trust.
    public var pinSHA256 = ""

    public init() {}

    public static func parseList(_ s: String) -> [String] {
        s.split(whereSeparator: { $0 == "," || $0 == " " || $0 == "\n" || $0 == ";" }).map(String.init)
    }

    /// Human-readable problems; empty when the profile is usable.
    public func validate() -> [String] {
        var e: [String] = []
        if name.trimmingCharacters(in: .whitespaces).isEmpty { e.append("Name is required") }
        let host = server.trimmingCharacters(in: .whitespaces)
        if host.isEmpty || host.contains(" ") || host.contains("/") || host.contains("'") { e.append("Server must be a host name or IP address") }
        if !(1...65535).contains(port) { e.append("Port must be 1-65535") }
        if username.isEmpty { e.append("Username is required") }
        for r in routes where !HelperCommand.isCIDR(r) { e.append("Invalid route '\(r)' (use IPv4 CIDR like 10.0.0.0/8)") }
        for d in dns where !HelperCommand.isIPv4(d) { e.append("Invalid DNS server '\(d)'") }
        for d in dnsDomains where !HelperCommand.isDomain(d) { e.append("Invalid DNS domain '\(d)'") }
        if !(576...9000).contains(mtu) { e.append("MTU must be 576-9000") }
        if !pinSHA256.isEmpty, Data(hex: pinSHA256)?.count != 32 { e.append("Pin must be 64 hex characters (SHA-256)") }
        if routes.isEmpty && !defaultRoute { e.append("Add routes or enable 'route all traffic', otherwise nothing is reachable") }
        return e
    }

    public var netOptions: NetConfig.Options {
        var o = NetConfig.Options()
        o.routes = routes; o.defaultRoute = defaultRoute; o.dns = dns; o.dnsDomains = dnsDomains; o.mtu = mtu
        return o
    }
}

/// Profiles as JSON in a directory (normally ~/Library/Application Support/SSTPClient). No secrets are stored here.
public final class ProfileStore {
    public let url: URL
    public init(directory: URL) { url = directory.appendingPathComponent("profiles.json") }

    public static func defaultDirectory() -> URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("SSTPClient", isDirectory: true)
    }

    public func load() throws -> [Profile] {
        guard FileManager.default.fileExists(atPath: url.path) else { return [] }
        return try JSONDecoder().decode([Profile].self, from: Data(contentsOf: url))
    }

    public func save(_ profiles: [Profile]) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        try enc.encode(profiles).write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
}

/// Password in the user's login keychain (generic password, no access group, no entitlements).
public enum KeychainPassword {
    static let service = "org.sstp-client.profile-password"

    private static func query(_ id: UUID) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: id.uuidString]
    }

    public static func get(_ id: UUID) -> String? {
        var q = query(id)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
        return String(data: d, encoding: .utf8)
    }

    @discardableResult
    public static func set(_ id: UUID, password: String) -> Bool {
        let data = Data(password.utf8)
        if SecItemUpdate(query(id) as CFDictionary, [kSecValueData as String: data] as CFDictionary) == errSecSuccess { return true }
        var q = query(id)
        q[kSecValueData as String] = data
        return SecItemAdd(q as CFDictionary, nil) == errSecSuccess
    }

    public static func delete(_ id: UUID) { SecItemDelete(query(id) as CFDictionary) }
}
