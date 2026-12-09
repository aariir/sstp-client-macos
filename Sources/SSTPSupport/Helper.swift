import Foundation
import CryptoKit
import SSTPKit

// Privilege split: the TLS/PPP/auth connection runs as the normal user (so it sees the user's keychain trust),
// and only utun creation, ifconfig, route and scutil DNS run in a small root helper (this binary with --helper
// or --helper-connect). Commands are line based and validated by `HelperCommand`; the utun descriptor is
// passed back with SCM_RIGHTS. The helper removes everything it added when the socket closes or on SIGTERM.
//
// Replies: `OK [...]` / `ERR text`, preceded by any number of `LOG text` lines (helper diagnostics).

private func sendLine(_ fd: Int32, _ text: String, passing: Int32? = nil) -> Bool {
    var bytes = Array((text + "\n").utf8)
    var ok = false
    bytes.withUnsafeMutableBytes { raw in
        var iov = iovec(iov_base: raw.baseAddress, iov_len: raw.count)
        var ctl = [UInt8](repeating: 0, count: 32)
        withUnsafeMutablePointer(to: &iov) { iovp in
            var msg = msghdr()
            msg.msg_iov = iovp; msg.msg_iovlen = 1
            ctl.withUnsafeMutableBytes { cb in
                if let pfd = passing {
                    let len = MemoryLayout<cmsghdr>.size + 4       // CMSG_LEN(sizeof(int))
                    cb.storeBytes(of: UInt32(len), toByteOffset: 0, as: UInt32.self)
                    cb.storeBytes(of: SOL_SOCKET, toByteOffset: 4, as: Int32.self)
                    cb.storeBytes(of: SCM_RIGHTS, toByteOffset: 8, as: Int32.self)
                    cb.storeBytes(of: pfd, toByteOffset: 12, as: Int32.self)
                    msg.msg_control = cb.baseAddress
                    msg.msg_controllen = socklen_t(16)             // CMSG_SPACE(sizeof(int))
                }
                ok = sendmsg(fd, &msg, 0) == raw.count
            }
        }
    }
    return ok
}

/// Reads bytes plus an optional passed descriptor.
private final class LineReader {
    let fd: Int32
    private var buf = Data()
    var receivedFD: Int32?
    init(fd: Int32) { self.fd = fd }

    func readLine() -> String? {
        while true {
            if let i = buf.firstIndex(of: 10) {
                let line = String(decoding: buf[buf.startIndex..<i], as: UTF8.self)
                buf.removeSubrange(buf.startIndex...i)
                return line
            }
            if buf.count > 65536 { return nil }
            var chunk = [UInt8](repeating: 0, count: 4096)
            var ctl = [UInt8](repeating: 0, count: 32)
            var n = -1
            chunk.withUnsafeMutableBytes { raw in
                var iov = iovec(iov_base: raw.baseAddress, iov_len: raw.count)
                withUnsafeMutablePointer(to: &iov) { iovp in
                    var msg = msghdr()
                    msg.msg_iov = iovp; msg.msg_iovlen = 1
                    ctl.withUnsafeMutableBytes { cb in
                        msg.msg_control = cb.baseAddress
                        msg.msg_controllen = socklen_t(cb.count)
                        n = recvmsg(fd, &msg, 0)
                        if n > 0, Int(msg.msg_controllen) >= 16,
                           cb.load(fromByteOffset: 4, as: Int32.self) == SOL_SOCKET,
                           cb.load(fromByteOffset: 8, as: Int32.self) == SCM_RIGHTS {
                            receivedFD = cb.load(fromByteOffset: 12, as: Int32.self)
                        }
                    }
                }
            }
            if n <= 0 { return nil }
            buf.append(contentsOf: chunk[0..<n])
        }
    }
}

// MARK: - Root side

public enum HelperServer {
    nonisolated(unsafe) private static var signalSources: [DispatchSourceSignal] = []

    private static func fail(_ s: String) -> Never {
        FileHandle.standardError.write(Data("[helper] \(s)\n".utf8)); exit(1)
    }

    /// `sstp-cli --helper`: the control socket is stdin (started by the CLI through sudo).
    public static func runStdin() -> Never {
        guard geteuid() == 0 else { fail("must run as root (it is started through sudo by sstp-cli)") }
        var st = stat()
        guard fstat(0, &st) == 0, (st.st_mode & S_IFMT) == S_IFSOCK else { fail("stdin is not the control socket; not meant to be run by hand") }
        serve(sock: 0)
    }

    /// `--helper-connect <socket> <uid>`: connect to a socket created by the unprivileged app (which owns the
    /// directory). The path must be a socket owned by `uid` in a 0700 directory owned by `uid`.
    public static func runConnect(path: String, uid: uid_t) -> Never {
        guard geteuid() == 0 else { fail("must run as root") }
        var st = stat(), dirSt = stat()
        let dir = (path as NSString).deletingLastPathComponent
        guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFSOCK, st.st_uid == uid,
              lstat(dir, &dirSt) == 0, (dirSt.st_mode & S_IFMT) == S_IFDIR, dirSt.st_uid == uid, dirSt.st_mode & 0o077 == 0
        else { fail("socket path \(path) is not a private socket owned by uid \(uid)") }
        let s = socket(AF_UNIX, SOCK_STREAM, 0)
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard s >= 0, bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { fail("bad socket path") }
        withUnsafeMutableBytes(of: &addr.sun_path) { for (i, b) in bytes.enumerated() { $0[i] = b }; $0[bytes.count] = 0 }
        let rc = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(s, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        guard rc == 0 else { fail("cannot connect to \(path): \(String(cString: strerror(errno)))") }
        // The listener must really be the invoking user, not something that replaced the socket after the checks.
        var cred = xucred()
        var clen = socklen_t(MemoryLayout<xucred>.size)
        guard getsockopt(s, 0 /* SOL_LOCAL */, 1 /* LOCAL_PEERCRED */, &cred, &clen) == 0, cred.cr_uid == uid
        else { fail("socket listener is not owned by uid \(uid); refusing") }
        // The app launched us from a root-owned private copy; remove it (the running image stays mapped).
        let exe = CommandLine.arguments[0]
        if exe.hasPrefix("/var/run/sstp-helper.") || exe.hasPrefix("/private/var/run/sstp-helper.") {
            unlink(exe); rmdir((exe as NSString).deletingLastPathComponent)
        }
        serve(sock: s)
    }

    private static func serve(sock: Int32) -> Never {
        signal(SIGINT, SIG_IGN); signal(SIGPIPE, SIG_IGN)
        let q = DispatchQueue(label: "sstp.helper")
        var utun: Utun?
        var net: NetConfig?
        var cleaned = false
        func log(_ s: String) { _ = sendLine(sock, "LOG " + s.replacingOccurrences(of: "\n", with: " ")) }
        func reset() { net?.cleanup(); utun?.close(); net = nil; utun = nil }
        func cleanup() { guard !cleaned else { return }; cleaned = true; reset() }
        for s in [SIGTERM, SIGHUP] {
            signal(s, SIG_IGN)
            let src = DispatchSource.makeSignalSource(signal: s, queue: q)
            src.setEventHandler { cleanup(); exit(0) }
            src.resume()
            signalSources.append(src)
        }

        _ = sendLine(sock, "READY")
        let reader = LineReader(fd: sock)
        DispatchQueue.global().async {
            while let line = reader.readLine() {
                q.sync {
                    guard let cmd = HelperCommand.parse(line) else { _ = sendLine(sock, "ERR rejected command"); return }
                    switch cmd {
                    case .quit: cleanup(); _ = sendLine(sock, "OK"); exit(0)
                    case .reset: reset(); _ = sendLine(sock, "OK")
                    case .utun:
                        guard utun == nil else { _ = sendLine(sock, "ERR utun already created"); return }
                        do {
                            let u = try Utun()
                            utun = u
                            net = NetConfig(utunName: u.name, log: { log("[net] \($0)") })
                            _ = sendLine(sock, "OK \(u.name)", passing: u.fd)
                        } catch { _ = sendLine(sock, "ERR \(error)") }
                    default:
                        guard let n = net else { _ = sendLine(sock, "ERR no utun yet"); return }
                        switch cmd {
                        case .address(let l, let p, let m): n.configureInterface(local: l, peer: p, mtu: m)
                        case .route(let c): n.addRoute(cidr: c)
                        case .hostRoute(let h): n.protectServer([h])
                        case .defaultRoute: n.addDefaultRoutes()
                        case .dns(let s, let d): n.setDNS(s, domains: d)
                        default: break
                        }
                        _ = sendLine(sock, "OK")
                    }
                }
            }
            // parent closed the socket or died
            q.sync { cleanup() }
            exit(0)
        }
        dispatchMain()
    }
}

// MARK: - Helper binary validation (unprivileged side)

public enum HelperLocator {
    public struct Failure: Error, CustomStringConvertible { public let description: String }

    /// Checks the file we are about to run as root: a regular file (not a symlink), executable, owned by `uid`
    /// or root, not group/world-writable, in a directory with the same properties. Returns warnings.
    public static func validate(path: String, uid: uid_t = getuid()) throws -> [String] {
        var st = stat(), dst = stat()
        guard lstat(path, &st) == 0 else { throw Failure(description: "helper not found at \(path)") }
        guard (st.st_mode & S_IFMT) == S_IFREG else { throw Failure(description: "helper \(path) is not a regular file (symlinks are refused)") }
        guard st.st_mode & 0o111 != 0 else { throw Failure(description: "helper \(path) is not executable") }
        guard st.st_uid == uid || st.st_uid == 0 else { throw Failure(description: "helper \(path) is owned by another user (uid \(st.st_uid))") }
        guard st.st_mode & 0o022 == 0 else { throw Failure(description: "helper \(path) is group/world-writable") }
        let dir = (path as NSString).deletingLastPathComponent
        guard lstat(dir, &dst) == 0, dst.st_uid == uid || dst.st_uid == 0, dst.st_mode & 0o022 == 0 else {
            throw Failure(description: "helper directory \(dir) is group/world-writable or owned by another user")
        }
        var warnings: [String] = []
        if st.st_uid != 0 {
            warnings.append("helper is owned by uid \(st.st_uid), not root: any process running as you could replace it before the next elevation (see README trust model)")
        }
        return warnings
    }

    /// Locates `sstp-helper` in `Contents/Resources` of the running app bundle, or `sstp-cli` next to this executable.
    public static func defaultPath() -> String? {
        let fm = FileManager.default
        var candidates: [String] = []
        if let res = Bundle.main.resourcePath { candidates.append(res + "/sstp-helper") }
        if let exe = Bundle.main.executablePath { candidates.append((exe as NSString).deletingLastPathComponent + "/sstp-cli") }
        return candidates.first { fm.isExecutableFile(atPath: $0) }
    }

    public static func sha256Hex(path: String) -> String? {
        guard let d = FileManager.default.contents(atPath: path) else { return nil }
        return SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined()
    }
}

// MARK: - Unprivileged side

public final class HelperClient {
    public struct Failure: Error, CustomStringConvertible { public let description: String }
    public var onLog: ((String) -> Void)?
    private var process: Process?
    private let sock: Int32
    private let reader: LineReader
    private let lock = NSLock()

    private init(sock: Int32, process: Process?, onLog: ((String) -> Void)?) {
        self.sock = sock; self.process = process; self.onLog = onLog
        reader = LineReader(fd: sock)
    }

    private func waitReady() throws {
        while let line = reader.readLine() {
            if line == "READY" { return }
            if line.hasPrefix("LOG ") { onLog?(String(line.dropFirst(4))) }
        }
        close(sock)
        throw Failure(description: "the root helper did not start (elevation refused or failed)")
    }

    /// CLI path: starts `sudo <this binary> --helper` with a socketpair as its stdin; blocks while sudo asks for the password.
    public static func startWithSudo(onLog: ((String) -> Void)? = nil) throws -> HelperClient {
        var fds: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else { throw Failure(description: "socketpair failed") }
        let exe = Bundle.main.executablePath ?? CommandLine.arguments[0]
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        p.arguments = ["--", exe, "--helper"]
        p.standardInput = FileHandle(fileDescriptor: fds[1], closeOnDealloc: false)
        do { try p.run() } catch { close(fds[0]); close(fds[1]); throw Failure(description: "cannot start sudo: \(error)") }
        close(fds[1])
        let c = HelperClient(sock: fds[0], process: p, onLog: onLog)
        try c.waitReady()
        return c
    }

    /// App path: listens on a private unix socket and has the helper (validated `helperPath`) connect to it as root.
    /// First tries `sudo -n` (works if the admin installed the optional sudoers drop-in), then the macOS
    /// administrator-password dialog via osascript. Blocks until connected, cancelled or timed out.
    public static func startElevated(helperPath: String, allowSudoers: Bool = true, prompt: String = "SSTP Client needs administrator rights to create the VPN network interface and routes.",
                                     onLog: ((String) -> Void)? = nil) throws -> HelperClient {
        let warnings = try HelperLocator.validate(path: helperPath)
        for w in warnings { onLog?("warning: \(w)") }
        guard !helperPath.contains("\n"), !helperPath.contains("\0") else { throw Failure(description: "unsupported characters in helper path") }
        let uid = getuid()

        let dir = NSTemporaryDirectory() + "sstp-" + UUID().uuidString.prefix(8)
        guard mkdir(dir, 0o700) == 0 else { throw Failure(description: "cannot create \(dir)") }
        let sockPath = dir + "/h.sock"
        defer { unlink(sockPath); rmdir(dir) }
        let ls = socket(AF_UNIX, SOCK_STREAM, 0)
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(sockPath.utf8)
        guard ls >= 0, bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { throw Failure(description: "socket path too long") }
        withUnsafeMutableBytes(of: &addr.sun_path) { for (i, b) in bytes.enumerated() { $0[i] = b }; $0[bytes.count] = 0 }
        let rc = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(ls, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        guard rc == 0, chmod(sockPath, 0o600) == 0, listen(ls, 1) == 0 else { close(ls); throw Failure(description: "cannot listen on \(sockPath)") }
        defer { close(ls) }

        func launch(_ exe: String, _ args: [String]) -> Process? {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: exe); p.arguments = args
            p.standardInput = FileHandle.nullDevice; p.standardOutput = FileHandle.nullDevice
            let err = Pipe(); p.standardError = err
            do { try p.run(); return p } catch { return nil }
        }
        /// Waits for the helper to connect; `abortWhenExited` fails fast when the launcher process dies non-zero.
        func accept(timeout: TimeInterval, launcher: Process, abortOnFailure: Bool) -> Int32? {
            let deadline = Date().addingTimeInterval(timeout)
            var exitedAt: Date?
            while Date() < deadline {
                var pfd = pollfd(fd: ls, events: Int16(POLLIN), revents: 0)
                if poll(&pfd, 1, 250) > 0 {
                    let c = Darwin.accept(ls, nil, nil)
                    if c >= 0 { return c }
                }
                if !launcher.isRunning {
                    if abortOnFailure && launcher.terminationStatus != 0 { return nil }
                    // launcher finished OK (helper was backgrounded): allow a few seconds for it to connect
                    if exitedAt == nil { exitedAt = Date() }
                    if Date().timeIntervalSince(exitedAt!) > 10 { return nil }
                }
            }
            return nil
        }
        func verified(_ fd: Int32) -> Bool {
            var cred = xucred()
            var len = socklen_t(MemoryLayout<xucred>.size)
            return getsockopt(fd, 0 /* SOL_LOCAL */, 1 /* LOCAL_PEERCRED */, &cred, &len) == 0 && cred.cr_uid == 0
        }
        func finish(_ fd: Int32, _ p: Process?) throws -> HelperClient {
            guard verified(fd) else { close(fd); throw Failure(description: "helper connection is not from root; refusing") }
            let c = HelperClient(sock: fd, process: p, onLog: onLog)
            try c.waitReady()
            return c
        }

        // The sudoers drop-in is only honoured for a root-owned helper: with a user-owned one, anything running as
        // the user could swap the binary and obtain root without a prompt.
        var helperStat = stat()
        let rootOwned = lstat(helperPath, &helperStat) == 0 && helperStat.st_uid == 0
        if allowSudoers, rootOwned, let p = launch("/usr/bin/sudo", ["-n", "--", helperPath, "--helper-connect", sockPath, String(uid)]) {
            if let fd = accept(timeout: 4, launcher: p, abortOnFailure: true) {
                onLog?("helper started through passwordless sudo")
                return try finish(fd, p)
            }
            if p.isRunning { p.terminate() }
            onLog?("passwordless sudo not available; asking for administrator authorization")
        }

        guard let hash = HelperLocator.sha256Hex(path: helperPath) else { throw Failure(description: "cannot read helper") }
        let script = elevationScript(helperPath: helperPath, socketPath: sockPath, uid: uid, sha256: hash, prompt: prompt)
        guard let osa = launch("/usr/bin/osascript", ["-e", script]) else { throw Failure(description: "cannot run osascript") }
        guard let fd = accept(timeout: 180, launcher: osa, abortOnFailure: true) else {
            if osa.isRunning { osa.terminate() }
            throw Failure(description: "administrator authorization was cancelled or the helper did not start")
        }
        return try finish(fd, nil)
    }

    /// Quotes `s` as one POSIX shell word.
    public static func shellQuote(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }

    /// Quotes `s` as an AppleScript string literal.
    public static func appleScriptQuote(_ s: String) -> String {
        "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }

    /// The AppleScript run through `osascript`. As root it copies the helper to a private root-owned directory,
    /// verifies the copy's SHA-256 and starts it detached. All interpolated values are quoted for both layers.
    public static func elevationScript(helperPath: String, socketPath: String, uid: uid_t, sha256: String, prompt: String) -> String {
        let shell = "d=$(/usr/bin/mktemp -d /var/run/sstp-helper.XXXXXX) && /bin/cp \(shellQuote(helperPath)) \"$d/sstp-helper\" && /bin/chmod 755 \"$d/sstp-helper\" && "
            + "[ \"$(/usr/bin/shasum -a 256 < \"$d/sstp-helper\" | /usr/bin/awk '{print $1}')\" = \(shellQuote(sha256)) ] && "
            + "( \"$d/sstp-helper\" --helper-connect \(shellQuote(socketPath)) \(uid) </dev/null >/dev/null 2>&1 & )"
        return "do shell script \(appleScriptQuote(shell)) with prompt \(appleScriptQuote(prompt)) with administrator privileges"
    }

    @discardableResult
    public func send(_ cmd: HelperCommand) throws -> String {
        lock.lock(); defer { lock.unlock() }
        guard sendLine(sock, cmd.line) else { throw Failure(description: "helper connection lost") }
        while let reply = reader.readLine() {
            if reply.hasPrefix("LOG ") { onLog?(String(reply.dropFirst(4))); continue }
            guard reply.hasPrefix("OK") else { throw Failure(description: "helper refused '\(cmd.line)': \(reply)") }
            return reply
        }
        throw Failure(description: "helper connection lost")
    }

    public func createUtun() throws -> Utun {
        let reply = try send(.utun)
        guard let fd = reader.receivedFD else { throw Failure(description: "helper did not pass the utun descriptor") }
        return Utun(fd: fd, name: String(reply.dropFirst(3)))
    }

    /// Creates the interface and applies address, routes and DNS from `options` and the negotiated `ip`.
    public func configureTunnel(ip c: IPConfig, serverHost: String, options o: NetConfig.Options) throws -> (Utun, dns: [String]) {
        let u = try createUtun()
        let local = c.address.description
        let peer = c.peerAddress.isZero ? local : c.peerAddress.description
        try send(.address(local: local, peer: peer, mtu: o.mtu))
        if o.defaultRoute { for ip in NetConfig.resolveIPv4(serverHost) { try send(.hostRoute(ip)) } }
        for cidr in o.routes { try send(.route(cidr: cidr)) }
        if o.defaultRoute { try send(.defaultRoute) }
        let servers = o.dns.isEmpty ? c.dns.map { $0.description } : o.dns
        if !o.noDNS, !servers.isEmpty { try send(.dns(servers: servers, domains: o.dnsDomains)) }
        return (u, servers)
    }

    /// Asks the helper to remove its routes/DNS and exit.
    public func stop() {
        _ = try? send(.quit)
        close(sock)
        if let p = process { for _ in 0..<50 where p.isRunning { usleep(100_000) } }
    }
}
