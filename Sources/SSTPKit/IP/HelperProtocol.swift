import Foundation

/// Line protocol between the unprivileged `sstp-cli` and its root helper. The helper only accepts what parses
/// and validates here, so a confused or compromised parent cannot make it run arbitrary commands.
public enum HelperCommand: Equatable {
    case utun
    case address(local: String, peer: String, mtu: Int)
    case route(cidr: String)
    case hostRoute(String)          // IPv4 host routed via the original default gateway (VPN server protection)
    case defaultRoute               // 0.0.0.0/1 + 128.0.0.0/1 into the tunnel
    case dns(servers: [String], domains: [String])
    case reset                      // remove routes/DNS/interface so a new UTUN can follow (reconnect)
    case quit

    public static func isIPv4(_ s: String) -> Bool {
        var a = in_addr()
        return s.utf8.count <= 15 && s.allSatisfy { $0.isASCII && ($0.isNumber || $0 == ".") } && inet_pton(AF_INET, s, &a) == 1
    }

    public static func isCIDR(_ s: String) -> Bool {
        let p = s.split(separator: "/", omittingEmptySubsequences: false)
        guard p.count == 2, isIPv4(String(p[0])), let n = Int(p[1]), (1...32).contains(n) else { return false }
        return String(n) == p[1]
    }

    public static func isDomain(_ s: String) -> Bool {
        !s.isEmpty && s.utf8.count <= 253 && s.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "-") }
    }

    public static func parse(_ line: String) -> HelperCommand? {
        let f = line.split(separator: " ", omittingEmptySubsequences: false).map(String.init)
        switch (f.first, f.count) {
        case ("UTUN", 1): return .utun
        case ("QUIT", 1): return .quit
        case ("RESET", 1): return .reset
        case ("DEFAULT", 1): return .defaultRoute
        case ("ADDR", 4):
            guard isIPv4(f[1]), isIPv4(f[2]), let mtu = Int(f[3]), (576...9000).contains(mtu) else { return nil }
            return .address(local: f[1], peer: f[2], mtu: mtu)
        case ("ROUTE", 2): return isCIDR(f[1]) ? .route(cidr: f[1]) : nil
        case ("HOSTROUTE", 2): return isIPv4(f[1]) ? .hostRoute(f[1]) : nil
        case ("DNS", 3):
            let s = f[1].split(separator: ",").map(String.init)
            let d = f[2] == "-" ? [] : f[2].split(separator: ",").map(String.init)
            guard (1...8).contains(s.count), s.allSatisfy(isIPv4), d.count <= 16, d.allSatisfy(isDomain) else { return nil }
            return .dns(servers: s, domains: d)
        default: return nil
        }
    }

    public var line: String {
        switch self {
        case .utun: return "UTUN"
        case .quit: return "QUIT"
        case .reset: return "RESET"
        case .defaultRoute: return "DEFAULT"
        case .address(let l, let p, let m): return "ADDR \(l) \(p) \(m)"
        case .route(let c): return "ROUTE \(c)"
        case .hostRoute(let h): return "HOSTROUTE \(h)"
        case .dns(let s, let d): return "DNS \(s.joined(separator: ",")) \(d.isEmpty ? "-" : d.joined(separator: ","))"
        }
    }
}
