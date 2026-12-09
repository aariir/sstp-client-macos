import Foundation
import SSTPKit

// Privilege split: the TLS/PPP/auth connection runs as the normal user (so it sees the user's keychain trust),
// and only utun creation, ifconfig, route and scutil DNS run in this small root helper (`sstp-cli --helper`,
// started through sudo). Commands are line based and validated by `HelperCommand`; the utun descriptor is
// passed back with SCM_RIGHTS. The helper removes everything it added when the socket closes or on SIGTERM.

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

enum HelperServer {
    static func run() -> Never {
        func err(_ s: String) { FileHandle.standardError.write(Data("[helper] \(s)\n".utf8)) }
        guard geteuid() == 0 else { err("must run as root (it is started through sudo by sstp-cli)"); exit(1) }
        let sock: Int32 = 0
        var st = stat()
        guard fstat(sock, &st) == 0, (st.st_mode & S_IFMT) == S_IFSOCK else { err("stdin is not the control socket; not meant to be run by hand"); exit(1) }
        signal(SIGINT, SIG_IGN); signal(SIGPIPE, SIG_IGN)

        let q = DispatchQueue(label: "sstp.helper")
        var utun: Utun?
        var net: NetConfig?
        var cleaned = false
        func cleanup() {
            guard !cleaned else { return }
            cleaned = true
            net?.cleanup(); utun?.close()
        }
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
                    case .utun:
                        guard utun == nil else { return void(sendLine(sock, "ERR utun already created")) }
                        do {
                            let u = try Utun()
                            utun = u
                            net = NetConfig(utunName: u.name, log: { err("[net] \($0)") })
                            _ = sendLine(sock, "OK \(u.name)", passing: u.fd)
                        } catch { _ = sendLine(sock, "ERR \(error)") }
                    default:
                        guard let n = net else { return void(sendLine(sock, "ERR no utun yet")) }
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
    nonisolated(unsafe) private static var signalSources: [DispatchSourceSignal] = []
}

private func void(_ b: Bool) {}

// MARK: - Unprivileged side

final class HelperClient {
    struct Failure: Error, CustomStringConvertible { let description: String }
    private let process = Process()
    private let sock: Int32
    private let reader: LineReader
    private let lock = NSLock()

    /// Starts `sudo sstp-cli --helper`; blocks while sudo asks for the password.
    init() throws {
        var fds: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else { throw Failure(description: "socketpair failed") }
        let exe = Bundle.main.executablePath ?? CommandLine.arguments[0]
        process.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        process.arguments = ["--", exe, "--helper"]
        process.standardInput = FileHandle(fileDescriptor: fds[1], closeOnDealloc: false)
        do { try process.run() } catch { close(fds[0]); close(fds[1]); throw Failure(description: "cannot start sudo: \(error)") }
        close(fds[1])
        sock = fds[0]
        reader = LineReader(fd: sock)
        guard reader.readLine() == "READY" else {
            close(sock)
            throw Failure(description: "the root helper did not start (sudo refused or failed)")
        }
    }

    @discardableResult
    func send(_ cmd: HelperCommand) throws -> String {
        lock.lock(); defer { lock.unlock() }
        guard sendLine(sock, cmd.line), let reply = reader.readLine() else { throw Failure(description: "helper connection lost") }
        guard reply.hasPrefix("OK") else { throw Failure(description: "helper refused '\(cmd.line)': \(reply)") }
        return reply
    }

    func createUtun() throws -> Utun {
        let reply = try send(.utun)
        guard let fd = reader.receivedFD else { throw Failure(description: "helper did not pass the utun descriptor") }
        return Utun(fd: fd, name: String(reply.dropFirst(3)))
    }

    /// Asks the helper to remove its routes/DNS and exit.
    func stop() {
        _ = try? send(.quit)
        close(sock)
        for _ in 0..<50 where process.isRunning { usleep(100_000) }
    }
}
