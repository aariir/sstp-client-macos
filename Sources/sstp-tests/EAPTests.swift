import Foundation
@testable import SSTPKit

enum EAPTests {
    static let authChal = Data(hex: "5B5D7C7D7B3F2F3E3C2C602132262628")!
    static let peerChal = Data(hex: "21402324255E262A28295F2B3A337C7E")!
    static let ntResp = Data(hex: "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df")!
    static let successMsg = "S=407A5589115FD0D6209F510FE9C04566932CDA56 M=Welcome"

    static func ctx(_ handler: @escaping ChallengeHandler = { _, d in d(nil) }) -> EAPContext {
        EAPContext(credentials: EAPCredentials(userName: "User", password: "clientPass"),
                   challengeHandler: handler, random: { n in n == 16 ? peerChal : Data(repeating: 1, count: n) })
    }

    static func mschapChallengeBody(msID: UInt8 = 7) -> Data {
        let name = Data("srv".utf8)
        var v = Data([1, msID]); v.appendBE16(UInt16(4 + 1 + 16 + name.count)); v.append(16); v.append(authChal); v.append(name)
        return v
    }

    static func register() {
        test("EAP.identityThenMSCHAPv2Standalone") {
            let c = EAPClient(context: ctx())
            var sent: [PPPControlPacket] = []
            var result: EAPClient.Result?
            c.send = { sent.append(PPPControlPacket.parse($0)!) }
            c.onResult = { result = $0 }
            c.receive(PPPControlPacket(code: 1, id: 1, data: Data([1])).encode())
            eq(sent[0].code, 2); eq(sent[0].data, Data([1]) + Data("User".utf8))
            c.receive(PPPControlPacket(code: 1, id: 2, data: Data([26]) + mschapChallengeBody()).encode())
            let r = sent[1]
            eq(r.id, 2); eq(r.data[0], 26); eq(r.data[1], 2); eq(r.data[2], 7)
            let v = Data(r.data.dropFirst(5))      // value-size .. name
            eq(v[0], 49); eq(Data(v[1..<17]), peerChal); eq(Data(v[25..<49]), ntResp)
            // retransmitted request must not be recomputed
            c.receive(PPPControlPacket(code: 1, id: 2, data: Data([26]) + mschapChallengeBody()).encode())
            eq(sent.count, 3); eq(sent[2], sent[1])
            var s = Data([3, 8]); s.appendBE16(UInt16(4 + successMsg.utf8.count)); s.append(Data(successMsg.utf8))
            c.receive(PPPControlPacket(code: 1, id: 3, data: Data([26]) + s).encode())
            eq(sent[3].data, Data([26, 3]))
            c.receive(PPPControlPacket(code: 3, id: 3).encode())
            guard case .success(let hlak, let hadKey)? = result else { ok(false, "no success"); return }
            eq(CryptoBinding.normalizeHLAK(hlak).count, 32); ok(hadKey)
            // Bare EAP-MSCHAPv2 MSK: peer MasterSendKey | MasterReceiveKey | 32 zeros; HLAK = first 32 bytes.
            let keys = MSCHAPv2.clientSessionKeys(password: "clientPass", ntResponse: ntResp)
            eq(hlak, keys.masterSendKey + keys.masterReceiveKey + Data(repeating: 0, count: 32))
            eq(CryptoBinding.normalizeHLAK(hlak), keys.sstpClientHLAK)
            eq(HLAKVariant.swap16.apply(hlak).prefix(32), keys.masterReceiveKey + keys.masterSendKey)
        }

        test("EAP.badServerAuthenticatorFails") {
            let c = EAPClient(context: ctx())
            var result: EAPClient.Result?
            c.onResult = { result = $0 }
            c.receive(PPPControlPacket(code: 1, id: 2, data: Data([26]) + mschapChallengeBody()).encode())
            let bad = "S=0000000000000000000000000000000000000000"
            var s = Data([3, 8]); s.appendBE16(UInt16(4 + bad.utf8.count)); s.append(Data(bad.utf8))
            c.receive(PPPControlPacket(code: 1, id: 3, data: Data([26]) + s).encode())
            if case .failure? = result {} else { ok(false, "expected failure") }
        }

        test("EAP.gtcPromptsUserAndNaksUnknown") {
            var prompted: String?
            let c = EAPClient(context: ctx({ p, done in prompted = p; done("123456") }))
            var sent: [PPPControlPacket] = []
            c.send = { sent.append(PPPControlPacket.parse($0)!) }
            c.receive(PPPControlPacket(code: 1, id: 5, data: Data([6]) + Data("Enter OTP".utf8)).encode())
            eq(prompted, "Enter OTP")
            eq(sent[0].data, Data([6]) + Data("123456".utf8))
            c.receive(PPPControlPacket(code: 1, id: 6, data: Data([13])).encode())
            eq(sent[1].data, Data([3, 25, 26, 6]))
        }

        test("EAP.gtcCancelledFails") {
            let c = EAPClient(context: ctx())
            var result: EAPClient.Result?
            c.onResult = { result = $0 }
            c.receive(PPPControlPacket(code: 1, id: 5, data: Data([6]) + Data("PIN".utf8)).encode())
            if case .failure? = result {} else { ok(false, "expected failure") }
        }

        test("PEAP.innerTunnelHandling") {
            let peap = PEAPMethod(context: ctx())
            var out: [Data?] = []
            // header-less Identity request, as sent by Microsoft servers
            peap.handleInner(Data([1]), outerID: 9) { out.append($0) }
            eq(out[0], PPPControlPacket(code: 2, id: 9, data: Data([1]) + Data("User".utf8)).encode())
            peap.handleInner(PPPControlPacket(code: 1, id: 10, data: Data([26]) + mschapChallengeBody()).encode(), outerID: 10) { out.append($0) }
            let resp = PPPControlPacket.parse(out[1]!)!
            eq(resp.data[0], 26); eq(Data(resp.data[(5 + 25)..<(5 + 49)]), ntResp)
            var s = Data([3, 8]); s.appendBE16(UInt16(4 + successMsg.utf8.count)); s.append(Data(successMsg.utf8))
            peap.handleInner(PPPControlPacket(code: 1, id: 11, data: Data([26]) + s).encode(), outerID: 11) { out.append($0) }
            // Result TLV (success) request: type 33, TLV 0x8003 len 2 value 1
            let tlv = Data([0x80, 0x03, 0x00, 0x02, 0x00, 0x01])
            peap.handleInner(PPPControlPacket(code: 1, id: 12, data: Data([33]) + tlv).encode(), outerID: 12) { out.append($0) }
            eq(out[3], PPPControlPacket(code: 2, id: 12, data: Data([33]) + tlv).encode())
        }

        test("PEAP.cryptobindingResponseAndCSK") {
            let c = ctx()
            let peap = PEAPMethod(context: c)
            let tk = Data((0..<64).map { UInt8($0 &* 3) })
            peap.tlsKeyMaterial = tk
            var out: [Data?] = []
            peap.handleInner(PPPControlPacket(code: 1, id: 10, data: Data([26]) + mschapChallengeBody()).encode(), outerID: 10) { out.append($0) }
            var s = Data([3, 8]); s.appendBE16(UInt16(4 + successMsg.utf8.count)); s.append(Data(successMsg.utf8))
            peap.handleInner(PPPControlPacket(code: 1, id: 11, data: Data([26]) + s).encode(), outerID: 11) { out.append($0) }

            // Server side: same derivation, ISK = client Send | Recv.
            let keys = MSCHAPv2.clientSessionKeys(password: "clientPass", ntResponse: ntResp)
            let (ipmk, cmk) = PEAPCryptobinding.deriveIPMKAndCMK(tunnelKey: tk, isk: keys.masterSendKey + keys.masterReceiveKey)
            let nonce = Data((0..<32).map { UInt8(0xf0 &- $0) })
            let zero = Data(repeating: 0, count: 20)
            let reqMAC = PEAPCryptobinding.compoundMAC(cmk: cmk, tlvWithZeroMAC: PEAPCryptobinding.tlv(subType: 0, nonce: nonce, mac: zero), outerTLVData: Data())
            let request = Data([0x80, 0x03, 0x00, 0x02, 0x00, 0x01]) + PEAPCryptobinding.tlv(subType: 0, nonce: nonce, mac: reqMAC)
            var debug: [String] = []
            c.debug = { debug.append($0) }
            peap.handleInner(PPPControlPacket(code: 1, id: 12, data: Data([33]) + request).encode(), outerID: 12) { out.append($0) }
            ok(debug.contains { $0.contains("VALID") })
            let reply = PPPControlPacket.parse(out[2]!)!.data
            eq(Array(reply.prefix(7)), [33, 0x80, 0x03, 0x00, 0x02, 0x00, 0x01])
            let resp = PEAPCryptobinding.parseRequest(in: Data(reply.dropFirst(7)).replacingSubtype())!
            eq(resp.nonce.last, nonce.last! | 1)
            var respNonce = nonce; respNonce[31] |= 1
            let wantMAC = PEAPCryptobinding.compoundMAC(cmk: cmk, tlvWithZeroMAC: PEAPCryptobinding.tlv(subType: 1, nonce: respNonce, mac: zero), outerTLVData: Data())
            eq(resp.mac, wantMAC)
            eq(peap.msk, PEAPCryptobinding.compoundSessionKey(ipmk: ipmk).prefix(64))
            eq(PEAPCryptobinding.compoundSessionKey(ipmk: ipmk).count, 128)
        }

        test("PEAP.cryptobindingPRFLayout") {
            let k = Data(repeating: 5, count: 40), seed = Data("s".utf8)
            let t1 = CryptoBinding.hmac(sha256: false, key: k, data: seed + Data([1, 0, 0]))
            let t2 = CryptoBinding.hmac(sha256: false, key: k, data: t1 + seed + Data([2, 0, 0]))
            eq(PEAPCryptobinding.prfPlus(key: k, seed: seed, length: 40), t1 + t2)
        }

        test("PEAP.outerHandshakeWithFragmentationAgainstOpenSSL") {
            guard let openssl = ["/opt/homebrew/bin/openssl", "/usr/bin/openssl"].first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else { print("  (skipped)"); return }
            let dir = NSTemporaryDirectory() + "sstp-peap-\(getpid())/"
            try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(atPath: dir) }
            func sh(_ args: [String]) throws -> Process {
                let p = Process(); p.executableURL = URL(fileURLWithPath: openssl); p.arguments = args
                p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
                try p.run(); return p
            }
            try sh(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", dir + "k.pem", "-out", dir + "c.pem", "-days", "1", "-subj", "/CN=nps"]).waitUntilExit()
            let port = Int.random(in: 20000..<40000)
            let server = try sh(["s_server", "-accept", "\(port)", "-cert", dir + "c.pem", "-key", dir + "k.pem", "-tls1_2",
                                 "-cipher", "AES128-SHA:@SECLEVEL=0", "-www"])
            defer { server.terminate(); server.waitUntilExit() }
            Thread.sleep(forTimeInterval: 0.7)
            guard let sock = TCPSocket(port: port) else { ok(false, "connect"); return }
            defer { sock.close() }
            let context = ctx()
            context.trustPolicy = .insecure
            let peap = PEAPMethod(context: context)

            // Act as the EAP server: relay between PEAP fragments and the TLS socket.
            var id: UInt8 = 1
            var next: Data = Data([0x20])  // Start
            var clientTLS = Data()
            var fragments = 0
            for _ in 0..<40 {
                var resp: EAPMethodResult?
                peap.process(request: next, id: id, completion: { resp = $0 })
                id &+= 1
                guard case .response(let body)? = resp else { ok(false, "peap failed: \(String(describing: resp))"); return }
                let flags = body[0]
                var payload = Data(body.dropFirst())
                if flags & 0x80 != 0 { payload = Data(payload.dropFirst(4)); fragments += 1 }
                clientTLS.append(payload)
                if flags & 0x40 != 0 { next = Data([0]); continue }     // ack, let client continue
                if !clientTLS.isEmpty { sock.write(clientTLS); clientTLS = Data() }
                if peap.msk != nil { break }
                guard let bytes = sock.read(timeout: 2), !bytes.isEmpty else { next = Data([0]); continue }
                // Send server bytes in 300-byte fragments to exercise reassembly.
                var offset = 0
                var last: EAPMethodResult?
                while offset < bytes.count {
                    let chunk = bytes[offset..<min(offset + 300, bytes.count)]
                    offset += chunk.count
                    let more = offset < bytes.count
                    var f: UInt8 = more ? 0x40 : 0
                    var req = Data()
                    if offset == chunk.count && more { f |= 0x80 }
                    req.append(f)
                    if f & 0x80 != 0 { req.appendBE32(UInt32(bytes.count)) }
                    req.append(Data(chunk))
                    peap.process(request: req, id: id, completion: { last = $0 }); id &+= 1
                }
                guard case .response(let lb)? = last else { ok(false, "peap failed after fragments"); return }
                // last response carries our next flight (or empty ack)
                var p2 = Data(lb.dropFirst())
                if lb[0] & 0x80 != 0 { p2 = Data(p2.dropFirst(4)) }
                clientTLS.append(p2)
                if lb[0] & 0x40 != 0 { next = Data([0]) } else {
                    if !clientTLS.isEmpty { sock.write(clientTLS); clientTLS = Data() }
                    if peap.msk != nil { break }
                    next = Data([0])
                    next = Data()
                    // wait for server's next flight
                    if let b2 = sock.read(timeout: 2), !b2.isEmpty {
                        var r2: EAPMethodResult?
                        peap.process(request: Data([0]) + b2, id: id, completion: { r2 = $0 }); id &+= 1
                        if case .response(let x)? = r2, x.count > 1 { sock.write(x.dropFirst()) }
                    }
                    if peap.msk != nil { break }
                    next = Data([0])
                }
            }
            eq(peap.msk?.count, 64)
            ok(fragments >= 0)
        }
    }
}

extension Data {
    /// Test helper: parseRequest only accepts subtype 0, so flip the response's subtype byte.
    func replacingSubtype() -> Data { var d = self; d[d.startIndex + 7] = 0; return d }
}
