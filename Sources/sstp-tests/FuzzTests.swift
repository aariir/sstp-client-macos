import Foundation
@testable import SSTPKit

/// Deterministic robustness tests: untrusted bytes from the server (or the local utun) must never crash or
/// allocate unboundedly. A crash aborts the runner, so each target prints its name first.
struct XorShift {
    var s: UInt64
    mutating func next() -> UInt64 { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s }
    mutating func int(_ n: Int) -> Int { Int(next() % UInt64(max(n, 1))) }
    mutating func bytes(_ n: Int) -> Data { Data((0..<n).map { _ in UInt8(truncatingIfNeeded: next()) }) }
    /// Random buffer (sometimes biased towards small length fields) returned as a slice with a non-zero startIndex.
    mutating func buffer(max m: Int) -> Data {
        var d = bytes(int(m + 1))
        if !d.isEmpty && int(3) == 0 { for i in 0..<min(d.count, 8) where int(2) == 0 { d[i] = UInt8(int(8)) } }
        let pad = Data([0xAA, 0xBB, 0xCC])
        return (pad + d + pad).dropFirst(3).dropLast(3)
    }
}

enum FuzzTests {
    static let iterations = 4000

    static func register() {
        test("Fuzz.sstpFrameParser") {
            var r = XorShift(s: 0x1234_5678_9abc_def1)
            for _ in 0..<iterations {
                var p = SSTPFrameParser()
                for _ in 0..<(1 + r.int(4)) {
                    var d = r.buffer(max: 300)
                    if r.int(2) == 0, d.count >= 4 { d = Data([0x10, UInt8(r.int(2))]) + Data([UInt8(r.int(2)), UInt8(r.int(40))]) + d.dropFirst(4) }
                    _ = try? p.feed(d)
                }
            }
        }

        test("Fuzz.pppPrimitives") {
            var r = XorShift(s: 0x9e37_79b9_7f4a_7c15)
            for _ in 0..<iterations * 4 {
                let d = r.buffer(max: 64)
                _ = PPPFrame.decode(d)
                _ = PPPOption.parse(d)
                _ = PPPControlPacket.parse(d)
                _ = PEAPCryptobinding.parseRequest(in: d)
                _ = PEAPCryptobinding.tlvTypes(in: d)
                _ = TCPClamp.clampMSS(d, maxMSS: 1360)
            }
            // IPv4+TCP SYN with random options
            for _ in 0..<iterations {
                var ip = Data([0x45, 0, 0, 60, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2])
                var tcp = r.bytes(20); tcp[12] = UInt8(r.int(16) << 4); tcp[13] = 0x02
                ip.append(tcp); ip.append(r.bytes(r.int(40)))
                if r.int(4) == 0 { ip[0] = UInt8(0x40 | r.int(16)) }
                _ = TCPClamp.clampMSS(ip, maxMSS: 1360)
            }
        }

        test("Fuzz.helperCommand") {
            var r = XorShift(s: 42)
            let words = ["UTUN", "ADDR", "ROUTE", "HOSTROUTE", "DEFAULT", "DNS", "RESET", "QUIT", "10.0.0.0/8", "1.2.3.4", "-", "a.b", "1400", "999999999999999999999", "", "x;y", "$(id)"]
            for _ in 0..<20000 {
                let line = (0..<(1 + r.int(5))).map { _ in words[r.int(words.count)] }.joined(separator: r.int(8) == 0 ? "  " : " ")
                if let c = HelperCommand.parse(line) { eq(HelperCommand.parse(c.line), c) }
                _ = HelperCommand.parse(String(decoding: r.buffer(max: 40), as: UTF8.self))
            }
        }

        test("Fuzz.pppSessionAllProtocols") {
            var r = XorShift(s: 7)
            let protos: [UInt16] = [PPPProtocol.lcp, PPPProtocol.chap, PPPProtocol.eap, PPPProtocol.ipcp, 0x0021, 0x8057, 0x80fd, 0xc023, 0x1234]
            for round in 0..<200 {
                let s = PPPSession(config: PPPConfig(userName: "u", password: "p",
                                                     authMethods: round % 2 == 0 ? [.eap, .mschapv2] : [.mschapv2]))
                s.onSend = { _ in }
                s.start()
                for _ in 0..<60 {
                    let proto = protos[r.int(protos.count)]
                    if r.int(3) == 0 { s.receive(r.buffer(max: 80)); continue }
                    let body = r.buffer(max: 60)
                    let pkt = PPPControlPacket(code: UInt8(r.int(12)), id: UInt8(r.int(4)), data: body)
                    s.receive(PPPFrame.encode(protocol: proto, payload: pkt.encode()))
                }
            }
        }

        test("Fuzz.eapClientAndPEAP") {
            var r = XorShift(s: 99)
            for round in 0..<300 {
                let ctx = EAPContext(credentials: EAPCredentials(userName: "u", password: "p"),
                                     challengeHandler: { _, done in done("123456") })
                let c = EAPClient(context: ctx)
                c.send = { _ in }
                c.onResult = { _ in }
                var type: UInt8 = 25
                for i in 0..<40 {
                    if i == 0 { c.receive(PPPControlPacket(code: 1, id: 1, data: Data([1])).encode()); continue }
                    if r.int(5) == 0 { type = [25, 26, 6, 3, 1, 2, 13, 99][r.int(8)] }
                    var body = Data([type])
                    if type == 25 { body.append(UInt8([0x20, 0x00, 0x80, 0x40, 0xc0, 0x21][r.int(6)])); if r.int(2) == 0 { body.append(r.bytes(4)) } }
                    body.append(r.buffer(max: 100))
                    c.receive(PPPControlPacket(code: r.int(10) == 0 ? UInt8(r.int(6)) : 1, id: UInt8(2 + i / (1 + round % 3)), data: body).encode())
                }
            }
        }

        test("Fuzz.tlsClientRecords") {
            var r = XorShift(s: 2024)
            for _ in 0..<600 {
                let t = TLSClient()
                _ = t.start()
                for _ in 0..<(1 + r.int(8)) {
                    var rec = Data([UInt8([22, 20, 21, 23, 24, 0, 99][r.int(7)]), 3, 3])
                    let body = r.buffer(max: 200)
                    rec.appendBE16(UInt16(r.int(6) == 0 ? r.int(400) : body.count)); rec.append(body)
                    if (try? t.receive(rec)) == nil { break }
                }
            }
        }

        test("Fuzz.tlsHandshakeBufferIsBounded") {
            // A server that streams handshake records forever must be cut off, not buffered without limit.
            let t = TLSClient()
            _ = t.start()
            var rec = Data([22, 3, 3]); rec.appendBE16(16000); rec.append(Data(repeating: 0, count: 16000))
            // Handshake header declaring a 16 MB message that never completes.
            var first = Data([22, 3, 3]); first.appendBE16(16004); first.append(contentsOf: [2, 0xff, 0xff, 0xff]); first.append(Data(repeating: 0, count: 16000))
            var failed = false
            if (try? t.receive(first)) == nil { failed = true }
            var n = 0
            while !failed && n < 200 { if (try? t.receive(rec)) == nil { failed = true }; n += 1 }
            ok(failed, "oversized handshake message must be rejected")
        }
    }
}
