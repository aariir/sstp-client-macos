import Foundation
@testable import SSTPKit

enum TLSTests {
    static func register() {
        // RFC 5246 PRF test vector (widely circulated TLS 1.2 SHA-256 PRF vector)
        test("TLS.prfVector") {
            let secret = Data(hex: "9bbe436ba940f017b17652849a71db35")!
            let seed = Data(hex: "a0ba9f936cda311827a6f796ffd5198c")!
            let out = TLSClient.prf(secret: secret, label: "test label", seed: seed, length: 100)
            eq(out.hex.prefix(64), "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a")
        }

        // Interop with a real TLS stack (OpenSSL s_server) if one is installed.
        test("TLS.interopWithOpenSSL") {
            guard let openssl = ["/opt/homebrew/bin/openssl", "/usr/bin/openssl", "/usr/local/bin/openssl"]
                .first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else { print("  (skipped: no openssl)"); return }
            let dir = NSTemporaryDirectory() + "sstp-tls-\(getpid())/"
            try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(atPath: dir) }
            func sh(_ args: [String]) throws -> Process {
                let p = Process(); p.executableURL = URL(fileURLWithPath: openssl); p.arguments = args
                p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
                try p.run(); return p
            }
            let gen = try sh(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", dir + "k.pem", "-out", dir + "c.pem",
                              "-days", "1", "-subj", "/CN=localhost"])
            gen.waitUntilExit()
            for suite in ["AES128-SHA256", "AES256-SHA256", "AES128-SHA", "AES256-SHA"] {
                let port = Int.random(in: 20000..<40000)
                let keylog = dir + "keys-\(suite).log"
                let server = try sh(["s_server", "-accept", "\(port)", "-cert", dir + "c.pem", "-key", dir + "k.pem",
                                     "-tls1_2", "-cipher", "\(suite):@SECLEVEL=0", "-www", "-keylogfile", keylog])
                defer { server.terminate(); server.waitUntilExit() }
                Thread.sleep(forTimeInterval: 0.7)
                guard let sock = TCPSocket(port: port) else { ok(false, "connect \(suite)"); continue }
                let tls = TLSClient()
                var sendQueue = tls.start()
                var appData = Data()
                var sentRequest = false
                var deadline = Date().addingTimeInterval(8)
                while Date() < deadline {
                    if !sendQueue.isEmpty { sock.write(sendQueue); sendQueue = Data() }
                    guard let bytes = sock.read(timeout: 1) else { break }
                    if bytes.isEmpty { continue }
                    let r = try tls.receive(bytes)
                    sendQueue.append(r.out)
                    appData.append(r.appData)
                    if tls.isEstablished && !sentRequest {
                        sentRequest = true
                        sendQueue.append(try tls.encrypt(applicationData: Data("GET / HTTP/1.0\r\n\r\n".utf8)))
                    }
                    if String(decoding: appData, as: UTF8.self).contains("</pre>") { break }
                    deadline = max(deadline, Date())
                }
                ok(tls.isEstablished, "established \(suite)")
                ok(String(decoding: appData, as: UTF8.self).contains("HTTP/1.0 200"), "http response \(suite)")
                // master secret must equal what OpenSSL logged
                let log = (try? String(contentsOfFile: keylog, encoding: .utf8)) ?? ""
                let line = "CLIENT_RANDOM \(tls.clientRandomForTesting.hex) \(tls.masterSecretForTesting.hex)"
                ok(log.contains(line), "master secret matches keylog \(suite)")
                sock.close()
            }
        }
    }
}

final class TCPSocket {
    private let fd: Int32
    init?(port: Int) {
        fd = socket(AF_INET, SOCK_STREAM, 0)
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        if rc != 0 { Foundation.close(fd); return nil }
    }
    func write(_ d: Data) { d.withUnsafeBytes { _ = send(fd, $0.baseAddress, d.count, 0) } }
    /// nil on EOF/error, empty on timeout.
    func read(timeout: Int32) -> Data? {
        var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        if poll(&p, 1, timeout * 1000) == 0 { return Data() }
        var buf = [UInt8](repeating: 0, count: 65536)
        let n = recv(fd, &buf, buf.count, 0)
        return n > 0 ? Data(buf.prefix(n)) : nil
    }
    func close() { Foundation.close(fd) }
}
