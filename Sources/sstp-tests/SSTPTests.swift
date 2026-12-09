import Foundation
import CryptoKit
@testable import SSTPKit

enum SSTPTests {
    static func register() {
        test("SSTP.controlRoundTripAndFragmentation") {
            let m = SSTPControlMessage(type: 1, attributes: [SSTPAttribute(id: 1, value: Data([0, 1]))])
            let enc = m.encode()
            eq(Array(enc.prefix(4)), [0x10, 0x01, 0x00, 0x0e])
            var p = SSTPFrameParser()
            var frames = try p.feed(enc.prefix(5))
            eq(frames.count, 0)
            let data = SSTPCodec.encodeData(Data([0xff, 0x03, 0xc0, 0x21]))
            frames = try p.feed(enc.dropFirst(5) + data)
            eq(frames, [.control(m), .data(Data([0xff, 0x03, 0xc0, 0x21]))])
        }

        test("SSTP.prfPlusMatchesManualConstruction") {
            let key = Data(repeating: 0x0b, count: 32), seed = Data("SSTP inner method derived CMK".utf8)
            eq(seed.count, 29)
            let t1 = CryptoBinding.hmac(sha256: false, key: key, data: seed + Data([20, 0, 1]))
            eq(CryptoBinding.prfPlus(sha256: false, key: key, seed: seed, length: 20), t1)
            let t1b = CryptoBinding.hmac(sha256: false, key: key, data: seed + Data([40, 0, 1]))
            let t2 = CryptoBinding.hmac(sha256: false, key: key, data: t1b + seed + Data([40, 0, 2]))
            eq(CryptoBinding.prfPlus(sha256: false, key: key, seed: seed, length: 40), t1b + t2)
        }

        test("SSTP.callConnectedLayoutAndMAC") {
            let nonce = Data((0..<32).map { UInt8($0) })
            let cert = Data("fake certificate".utf8)
            let hlak = Data((0..<32).map { UInt8(0xa0 + $0 % 16) })
            for sha256 in [false, true] {
                let pkt = CryptoBinding.buildCallConnected(nonce: nonce, serverCertificateDER: cert,
                                                           hashProtocol: sha256 ? 2 : 1, hlak: hlak)
                eq(pkt.count, 112)
                eq(Array(pkt.prefix(8)), [0x10, 0x01, 0x00, 0x70, 0x00, 0x04, 0x00, 0x01])
                eq(Array(pkt[8..<12]), [0x00, 0x03, 0x00, 0x68])
                eq(pkt[15], sha256 ? 2 : 1)
                eq(Data(pkt[16..<48]), nonce)
                let ch = sha256 ? Data(SHA256.hash(data: cert)) : Data(Insecure.SHA1.hash(data: cert))
                eq(Data(pkt[48..<(48 + ch.count)]), ch)
                // Recompute the MAC with the field zeroed.
                var zeroed = pkt
                let macLen = sha256 ? 32 : 20
                zeroed.replaceSubrange(80..<112, with: Data(repeating: 0, count: 32))
                let cmk = CryptoBinding.prfPlus(sha256: sha256, key: hlak, seed: Data("SSTP inner method derived CMK".utf8), length: macLen)
                eq(Data(pkt[80..<(80 + macLen)]), CryptoBinding.hmac(sha256: sha256, key: cmk, data: zeroed))
            }
        }

        test("SSTP.hlakFromLongMSKUsesFirst32AndHashOverride") {
            let msk = Data((0..<64).map { UInt8($0) })
            let nonce = Data(repeating: 9, count: 32), cert = Data("c".utf8)
            let a = CryptoBinding.buildCallConnected(nonce: nonce, serverCertificateDER: cert, hashProtocol: 1, hlak: msk)
            let b = CryptoBinding.buildCallConnected(nonce: nonce, serverCertificateDER: cert, hashProtocol: 1, hlak: msk.prefix(32))
            eq(a, b)
            eq(HLAKVariant.swapped.apply(msk).prefix(1), Data([32]))
            eq(HLAKVariant.second.apply(msk).count, 32)

            // Server offers both hashes: default picks SHA256, override picks SHA1 and logs the dump.
            for (ov, want) in [(nil, UInt8(2)), (UInt8(1), UInt8(1))] as [(UInt8?, UInt8)] {
                let s = SSTPProtocol()
                var sent: [Data] = [], logs: [String] = []
                s.onSend = { sent.append($0) }; s.log = { logs.append($0) }; s.hashOverride = ov
                s.start()
                var cbr = Data([0, 0, 0, 3]); cbr.append(nonce)
                s.receive(SSTPControlMessage(type: 2, attributes: [SSTPAttribute(id: 4, value: cbr)]).encode())
                try! s.sendCallConnected(serverCertificateDER: cert, hlak: msk)
                eq(sent.last![15], want)
                ok(logs.contains { $0.contains("bitmask offered 0x3") })
            }
        }

        test("SSTP.protocolHandshakeAndEcho") {
            let s = SSTPProtocol()
            var sent: [Data] = []
            var accepted = false
            s.onSend = { sent.append($0) }
            s.onCallAccepted = { accepted = true }
            s.start()
            eq(sent[0], SSTPControlMessage(type: 1, attributes: [SSTPAttribute(id: 1, value: Data([0, 1]))]).encode())
            var cbr = Data([0, 0, 0, 3]); cbr.append(Data(repeating: 7, count: 32))
            s.receive(SSTPControlMessage(type: 2, attributes: [SSTPAttribute(id: 4, value: cbr)]).encode())
            ok(accepted)
            eq(s.hashProtocol, 2)
            s.receive(SSTPControlMessage(type: 8).encode())
            eq(sent.last!, SSTPControlMessage(type: 9).encode())
            for _ in 0..<60 { s.tick() }
            eq(sent.last!, SSTPControlMessage(type: 8).encode())
            try s.sendCallConnected(serverCertificateDER: Data([1, 2, 3]), hlak: Data(repeating: 0, count: 32))
            eq(s.state, .connected)
        }
    }
}
