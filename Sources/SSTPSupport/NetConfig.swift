import Foundation
import SSTPKit

/// Interface address, routes and DNS for the CLI. Only what we successfully added is removed again.
public final class NetConfig {
    public struct Options {
        public var routes: [String] = []
        public var defaultRoute = false
        public var dns: [String] = []
        public var dnsDomains: [String] = []
        public var noDNS = false
        public var mtu = 1400
        public init() {}
    }

    private let log: (String) -> Void
    private let utunName: String
    private var addedRoutes: [[String]] = []       // `route` argument lists (without the verb) we added
    private var dnsKey: String?
    private var cleaned = false
    private let stateFile: String?

    /// When running as root, what we changed is recorded in `/var/run` so `sstp-cli --cleanup` can undo it
    /// if the helper is killed without running its own cleanup.
    public static let stateDirectory = "/var/run"
    public static let statePrefix = "sstp-client."

    public init(utunName: String, log: @escaping (String) -> Void) {
        self.utunName = utunName; self.log = log
        stateFile = geteuid() == 0 ? "\(Self.stateDirectory)/\(Self.statePrefix)\(getpid()).state" : nil
    }

    private func persist() {
        guard let f = stateFile else { return }
        if addedRoutes.isEmpty && dnsKey == nil { unlink(f); return }
        var text = "pid \(getpid())\n"
        for r in addedRoutes { text += "route " + r.joined(separator: " ") + "\n" }
        if let k = dnsKey { text += "dns \(k)\n" }
        let fd = open(f, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { return log("cannot write recovery state \(f)") }
        _ = text.withCString { write(fd, $0, strlen($0)) }
        close(fd)
    }

    @discardableResult
    private func run(_ path: String, _ args: [String], input: String? = nil) -> (status: Int32, out: String) {
        log("$ \(path) \(args.joined(separator: " "))")
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe; p.standardError = pipe
        let inPipe = Pipe()
        if input != nil { p.standardInput = inPipe }
        do { try p.run() } catch { return (-1, "\(error)") }
        if let input { inPipe.fileHandleForWriting.write(Data(input.utf8)); inPipe.fileHandleForWriting.closeFile() }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: data, as: UTF8.self))
    }

    private func route(_ args: [String]) {
        let r = run("/sbin/route", ["-n", "add"] + args)
        if r.status == 0 { addedRoutes.append(args); persist() }
        else { log("route add \(args.joined(separator: " ")) failed (not removed later): \(r.out.trimmingCharacters(in: .whitespacesAndNewlines))") }
    }

    public func configureInterface(local: String, peer: String, mtu: Int) {
        run("/sbin/ifconfig", [utunName, "inet", local, peer, "netmask", "255.255.255.255", "mtu", String(mtu), "up"])
    }

    public func addRoute(cidr: String) { route(["-net", cidr, "-interface", utunName]) }

    public func addDefaultRoutes() {
        route(["-net", "0.0.0.0/1", "-interface", utunName])
        route(["-net", "128.0.0.0/1", "-interface", utunName])
    }

    public func apply(ip: IPConfig, serverHost: String, options o: Options) {
        let local = ip.address.description
        let peer = ip.peerAddress.isZero ? local : ip.peerAddress.description
        configureInterface(local: local, peer: peer, mtu: o.mtu)

        if o.defaultRoute { protectServer(Self.resolveIPv4(serverHost)) }
        for cidr in o.routes { addRoute(cidr: cidr) }
        if o.defaultRoute { addDefaultRoutes() }
        if o.routes.isEmpty && !o.defaultRoute {
            log("no --routes / --default-route given: only the tunnel address \(local) is reachable")
        }

        let servers = o.dns.isEmpty ? ip.dns.map { $0.description } : o.dns
        if !o.noDNS, !servers.isEmpty { setDNS(servers, domains: o.dnsDomains) }
    }

    /// Keep the path to the VPN server outside the tunnel when everything else is routed into it.
    public func protectServer(_ ips: [String]) {
        let g = run("/sbin/route", ["-n", "get", "default"]).out
        func field(_ k: String) -> String? {
            g.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
                .first { $0.hasPrefix(k + ":") }.map { String($0.dropFirst(k.count + 1)).trimmingCharacters(in: .whitespaces) }
        }
        let gw = field("gateway"), iface = field("interface")
        guard gw != nil || iface != nil else { return log("cannot determine the original default route; server host route NOT added") }
        for ip in ips {
            route(["-host", ip] + (gw != nil ? [gw!] : ["-interface", iface!]))
        }
    }

    public static func resolveIPv4(_ host: String) -> [String] {
        var hints = addrinfo(); hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else { return [] }
        defer { freeaddrinfo(res) }
        var out: [String] = []
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let a = cur {
            var addr = sockaddr_in()
            memcpy(&addr, a.pointee.ai_addr, MemoryLayout<sockaddr_in>.size)
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            var sin = addr.sin_addr
            inet_ntop(AF_INET, &sin, &buf, socklen_t(buf.count))
            let s = String(cString: buf)
            if !out.contains(s) { out.append(s) }
            cur = a.pointee.ai_next
        }
        return out
    }

    public func setDNS(_ servers: [String], domains: [String]) {
        let key = "State:/Network/Service/sstp-cli-\(getpid())/DNS"
        // Empty match domain makes this resolver apply to all names; --dns-domain narrows it (split DNS).
        let match = domains.isEmpty ? "\"\"" : domains.joined(separator: " ")
        let script = """
        d.init
        d.add ServerAddresses * \(servers.joined(separator: " "))
        d.add SupplementalMatchDomains * \(match)
        d.add InterfaceName \(utunName)
        set \(key)

        """
        let r = run("/usr/sbin/scutil", [], input: script)
        if r.status == 0 { dnsKey = key; persist(); log("DNS set via scutil: \(servers.joined(separator: ", ")) (\(domains.isEmpty ? "all domains" : domains.joined(separator: ", ")))") }
        else { log("scutil DNS setup failed: \(r.out)") }
    }

    public func cleanup() {
        guard !cleaned else { return }
        cleaned = true
        if let key = dnsKey {
            run("/usr/sbin/scutil", [], input: "remove \(key)\n")
            dnsKey = nil
        }
        for args in addedRoutes.reversed() {
            run("/sbin/route", ["-n", "delete"] + args)
        }
        addedRoutes.removeAll()
        persist()
    }

    // MARK: Recovery after a crashed helper

    private static func validRouteArgs(_ a: [String]) -> Bool {
        guard a.count >= 3 else { return false }
        func iface(_ s: String) -> Bool { s.range(of: "^[a-z]{2,8}[0-9]{1,3}$", options: .regularExpression) != nil }
        switch a[0] {
        case "-net": return a.count == 4 && HelperCommand.isCIDR(a[1]) && a[2] == "-interface" && iface(a[3])
        case "-host":
            if a.count == 3 { return HelperCommand.isIPv4(a[1]) && HelperCommand.isIPv4(a[2]) }
            return a.count == 4 && HelperCommand.isIPv4(a[1]) && a[2] == "-interface" && iface(a[3])
        default: return false
        }
    }

    /// Removes routes/DNS recorded by helpers that no longer run. Must run as root. Returns a report.
    public static func recoverStale(log: @escaping (String) -> Void) -> Int {
        let fm = FileManager.default
        var recovered = 0
        for name in ((try? fm.contentsOfDirectory(atPath: stateDirectory)) ?? []).sorted() where name.hasPrefix(statePrefix) && name.hasSuffix(".state") {
            let path = "\(stateDirectory)/\(name)"
            var st = stat()
            guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_uid == 0, st.st_mode & 0o022 == 0,
                  let text = try? String(contentsOfFile: path, encoding: .utf8) else { log("skipping untrusted state file \(path)"); continue }
            var pid: pid_t = 0
            var routes: [[String]] = [], dns: [String] = []
            for line in text.split(separator: "\n") {
                let f = line.split(separator: " ").map(String.init)
                switch f.first {
                case "pid": pid = f.count == 2 ? pid_t(f[1]) ?? 0 : 0
                case "route": routes.append(Array(f.dropFirst()))
                case "dns": if f.count == 2, f[1].range(of: "^State:/Network/Service/sstp-cli-[0-9]+/DNS$", options: .regularExpression) != nil { dns.append(f[1]) }
                default: break
                }
            }
            if pid > 0, kill(pid, 0) == 0 || errno == EPERM { log("helper \(pid) is still running; leaving \(name)"); continue }
            let n = NetConfig(utunName: "", log: log)
            for r in routes.reversed() where validRouteArgs(r) { n.run("/sbin/route", ["-n", "delete"] + r) }
            for k in dns { n.run("/usr/sbin/scutil", [], input: "remove \(k)\n") }
            unlink(path)
            recovered += 1
        }
        return recovered
    }
}
