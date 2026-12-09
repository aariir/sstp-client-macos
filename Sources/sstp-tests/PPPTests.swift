import Foundation
@testable import SSTPKit

enum PPPTests {
    static func register() {
        test("PPP.frameDecodeVariants") {
            eq(PPPFrame.decode(Data([0xff, 0x03, 0xc0, 0x21, 1, 2]))?.proto, 0xc021)
            eq(PPPFrame.decode(Data([0xc0, 0x21, 1, 2]))?.proto, 0xc021)
            eq(PPPFrame.decode(Data([0x21, 0x45]))?.proto, 0x0021)   // protocol field compression
        }

        test("PPP.optionParsing") {
            let o = PPPOption.parse(Data([1, 4, 5, 0xdc, 5, 6, 0, 0, 0, 1]))!
            eq(o.count, 2); eq(o[0], PPPOption(1, Data([5, 0xdc])))
            ok(PPPOption.parse(Data([1, 1])) == nil)
            ok(PPPOption.parse(Data([1, 9, 0])) == nil)
        }

        test("PPP.fullNegotiationWithMSCHAPv2AndIPCP") {
            var sent: [(UInt16, PPPControlPacket)] = []
            var authHLAK: Data?
            var ready: IPConfig?
            let s = PPPSession(config: PPPConfig(userName: "User", password: "clientPass", authMethods: [.mschapv2]))
            s.onSend = { f in let (p, d) = PPPFrame.decode(f)!; sent.append((p, PPPControlPacket.parse(d)!)) }
            s.onAuthenticated = { h, _ in authHLAK = h }
            s.onReady = { ready = $0 }
            func feed(_ proto: UInt16, _ p: PPPControlPacket) { s.receive(PPPFrame.encode(protocol: proto, payload: p.encode())) }
            s.start()
            eq(sent[0].0, PPPProtocol.lcp); eq(sent[0].1.code, 1)
            let ourLCPID = sent[0].1.id

            // Server Configure-Request: MRU, CHAP-MSv2, magic, plus an option we must reject (ACCM).
            let srvOpts = PPPOption.encode([PPPOption(1, Data([5, 0xdc])), PPPOption(3, Data([0xc2, 0x23, 0x81])),
                                            PPPOption(5, Data([1, 2, 3, 4])), PPPOption(2, Data([0, 0, 0, 0]))])
            feed(PPPProtocol.lcp, PPPControlPacket(code: 1, id: 1, data: srvOpts))
            eq(sent.last!.1.code, 4)  // Reject for ACCM
            feed(PPPProtocol.lcp, PPPControlPacket(code: 1, id: 2, data: PPPOption.encode([PPPOption(1, Data([5, 0xdc])), PPPOption(3, Data([0xc2, 0x23, 0x81])), PPPOption(5, Data([1, 2, 3, 4]))])))
            eq(sent.last!.1.code, 2)  // Ack
            feed(PPPProtocol.lcp, PPPControlPacket(code: 2, id: ourLCPID, data: sent[0].1.data))
            eq(s.lcp.state, .opened)
            eq(s.lcp.peerAuth, .mschapv2)

            // CHAP: use RFC 2759 challenge, our peer challenge is random so just check shape + feed success computed on the fly.
            var chal = Data([16]); chal.append(EAPTests.authChal); chal.append(Data("srv".utf8))
            feed(PPPProtocol.chap, PPPControlPacket(code: 1, id: 9, data: chal))
            let resp = sent.last!.1
            eq(sent.last!.0, PPPProtocol.chap); eq(resp.code, 2); eq(resp.id, 9); eq(resp.data[0], 49)
            let peerChal = Data(resp.data[1..<17]), nt = Data(resp.data[25..<49])
            let want = MSCHAPv2.generateNTResponse(authenticatorChallenge: EAPTests.authChal, peerChallenge: peerChal, userName: "User", password: "clientPass")
            eq(nt, want)
            let sresp = MSCHAPv2.authenticatorResponse(password: "clientPass", ntResponse: nt, peerChallenge: peerChal,
                                                       authenticatorChallenge: EAPTests.authChal, userName: "User")
            feed(PPPProtocol.chap, PPPControlPacket(code: 3, id: 9, data: Data((sresp + " M=ok").utf8)))
            eq(authHLAK, MSCHAPv2.clientSessionKeys(password: "clientPass", ntResponse: nt).sstpClientHLAK)

            // IPCP: our request has zeros, server NAKs with real values.
            let ipcpReq = sent.last { $0.0 == PPPProtocol.ipcp }!.1
            eq(ipcpReq.code, 1)
            let nak = PPPOption.encode([PPPOption(3, Data([10, 0, 0, 7])), PPPOption(0x81, Data([10, 0, 0, 1])), PPPOption(0x83, Data([10, 0, 0, 2]))])
            feed(PPPProtocol.ipcp, PPPControlPacket(code: 3, id: ipcpReq.id, data: nak))
            let req2 = sent.last { $0.0 == PPPProtocol.ipcp }!.1
            eq(PPPOption.parse(req2.data)!.first!.data, Data([10, 0, 0, 7]))
            feed(PPPProtocol.ipcp, PPPControlPacket(code: 2, id: req2.id, data: req2.data))
            feed(PPPProtocol.ipcp, PPPControlPacket(code: 1, id: 3, data: PPPOption.encode([PPPOption(3, Data([10, 0, 0, 1]))])))
            eq(ready, IPConfig(address: IPv4Address([10, 0, 0, 7]), peerAddress: IPv4Address([10, 0, 0, 1]),
                               dns: [IPv4Address([10, 0, 0, 1]), IPv4Address([10, 0, 0, 2])], mtu: 1400))

            // CCP from the server must be protocol-rejected; IP data flows both ways.
            feed(PPPProtocol.ccp, PPPControlPacket(code: 1, id: 1))
            eq(sent.last!.0, PPPProtocol.lcp); eq(sent.last!.1.code, 8)
            var got: Data?
            s.onIPPacket = { got = $0 }
            s.receive(PPPFrame.encode(protocol: PPPProtocol.ipv4, payload: Data([0x45, 0, 0, 20])))
            eq(got, Data([0x45, 0, 0, 20]))
            var raw: Data?
            s.onSend = { raw = $0 }
            s.sendIP(Data([0x45, 1, 2, 3]))
            eq(raw, Data([0xff, 0x03, 0x00, 0x21, 0x45, 1, 2, 3]))
        }

        test("PPP.configureRequestRetransmitsThenFails") {
            let s = PPPSession(config: PPPConfig(userName: "u", password: "p"))
            var count = 0
            var failure: String?
            s.onSend = { _ in count += 1 }
            s.onFailed = { failure = $0 }
            s.start()
            for _ in 0..<(3 * 12) { s.tick() }
            eq(count, 10)
            ok(failure != nil)
        }

        test("TCPClamp.rewritesMSSAndChecksum") {
            func syn(mss: Int) -> Data {
                var ip = Data([0x45, 0, 0, 44, 0, 1, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2])
                var tcp = Data([0x30, 0x39, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x60, 0x02, 0xff, 0xff, 0, 0, 0, 0, 2, 4, UInt8(mss >> 8), UInt8(mss & 255)])
                var pkt = ip + tcp
                let c = TCPClamp.tcpChecksum(pkt, ipHeaderLength: 20)
                tcp[16] = UInt8(c >> 8); tcp[17] = UInt8(c & 255)
                ip.append(tcp); pkt = ip
                return pkt
            }
            let out = TCPClamp.clampMSS(syn(mss: 1460), maxMSS: 1360)
            eq(Int(out[42]) << 8 | Int(out[43]), 1360)
            // checksum verifies: summing the segment incl. stored checksum with the pseudo header gives 0xffff -> ~ == 0
            var z = out; z[36] = 0; z[37] = 0
            let want = TCPClamp.tcpChecksum(z, ipHeaderLength: 20)
            eq(Int(out[36]) << 8 | Int(out[37]), Int(want))
            eq(TCPClamp.clampMSS(syn(mss: 1200), maxMSS: 1360), syn(mss: 1200))
        }

        test("HelperCommand.validatesAndRoundTrips") {
            let good: [HelperCommand] = [.utun, .quit, .reset, .defaultRoute, .address(local: "10.1.2.3", peer: "10.1.2.1", mtu: 1400),
                .route(cidr: "10.0.0.0/8"), .hostRoute("203.0.113.5"),
                .dns(servers: ["10.0.0.1", "10.0.0.2"], domains: ["corp.example"]), .dns(servers: ["10.0.0.1"], domains: [])]
            for c in good { eq(HelperCommand.parse(c.line), c) }
            for bad in ["", "ROUTE 10.0.0.0/0", "ROUTE 10.0.0.0/33", "ROUTE 10.0.0.0", "ROUTE 10.0.0.0/8;rm", "ROUTE 1.2.3/8",
                        "HOSTROUTE 1.2.3.4 -interface en0", "ADDR 10.0.0.1 10.0.0.2 20", "DNS 8.8.8.8 a;b", "DNS foo -", "UTUN extra", "rm -rf /"] {
                ok(HelperCommand.parse(bad) == nil, "should reject: \(bad)")
            }
        }
    }
}
