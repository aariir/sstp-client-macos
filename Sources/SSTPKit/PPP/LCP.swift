import Foundation

public enum PPPAuthMethod: Equatable { case eap, mschapv2 }

public final class LCP: ControlProtocol {
    public static let optMRU: UInt8 = 1, optAuth: UInt8 = 3, optMagic: UInt8 = 5
    public static let chapMSv2: UInt8 = 0x81

    public var mru: UInt16 = 1400
    public private(set) var magic: UInt32
    public private(set) var peerAuth: PPPAuthMethod?
    public private(set) var peerMRU: UInt16 = 1500
    /// Methods we are willing to use, in order of preference.
    public var allowed: [PPPAuthMethod]
    public var onProtocolReject: ((UInt16) -> Void)?

    public init(allowed: [PPPAuthMethod], magic: UInt32 = UInt32.random(in: 1...UInt32.max)) {
        self.allowed = allowed
        self.magic = magic
        super.init(protocolNumber: PPPProtocol.lcp)
    }

    private func authOption(_ m: PPPAuthMethod) -> PPPOption {
        switch m {
        case .eap: return PPPOption(Self.optAuth, Data([0xC2, 0x27]))
        case .mschapv2: return PPPOption(Self.optAuth, Data([0xC2, 0x23, Self.chapMSv2]))
        }
    }

    public override func buildRequest() -> [PPPOption] {
        var m = Data(); m.appendBE32(magic)
        var mruData = Data(); mruData.appendBE16(mru)
        return [PPPOption(Self.optMRU, mruData), PPPOption(Self.optMagic, m)]
    }

    public override func evaluate(peerRequest: [PPPOption]) -> Verdict {
        var rej: [PPPOption] = [], nak: [PPPOption] = []
        for o in peerRequest {
            switch o.type {
            case Self.optMRU:
                if o.data.count == 2 { peerMRU = o.data.be16(at: 0) } else { rej.append(o) }
            case Self.optMagic:
                if o.data.count == 4, o.data.be32(at: 0) == magic {
                    var m = Data(); m.appendBE32(UInt32.random(in: 1...UInt32.max))
                    nak.append(PPPOption(Self.optMagic, m))
                } else if o.data.count != 4 { rej.append(o) }
            case Self.optAuth:
                let proto = o.data.count >= 2 ? o.data.be16(at: 0) : 0
                if proto == PPPProtocol.eap, allowed.contains(.eap) {
                    peerAuth = .eap
                } else if proto == PPPProtocol.chap, o.data.count == 3, o.data[o.data.startIndex + 2] == Self.chapMSv2,
                          allowed.contains(.mschapv2) {
                    peerAuth = .mschapv2
                } else if let first = allowed.first {
                    nak.append(authOption(first))
                } else {
                    rej.append(o)
                }
            default:
                rej.append(o)
            }
        }
        if !rej.isEmpty { return .reject(rej) }
        if !nak.isEmpty { return .nak(nak) }
        return .ack
    }

    public override func peerNaked(_ options: [PPPOption]) {
        for o in options {
            if o.type == Self.optMRU, o.data.count == 2 { mru = o.data.be16(at: 0) }
            if o.type == Self.optMagic { magic = UInt32.random(in: 1...UInt32.max) }
        }
    }

    public override func handleOther(_ p: PPPControlPacket) -> Bool {
        switch p.code {
        case 9: // Echo-Request
            var d = Data(); d.appendBE32(magic)
            emit(PPPControlPacket(code: 10, id: p.id, data: d))
            return true
        case 10, 11, 7: // Echo-Reply, Discard-Request, Code-Reject
            return true
        case 8: // Protocol-Reject
            if p.data.count >= 2 { onProtocolReject?(p.data.be16(at: 0)) }
            return true
        default:
            return false
        }
    }

    public func sendProtocolReject(proto: UInt16, packet: Data) {
        var d = Data(); d.appendBE16(proto); d.append(packet.prefix(1400))
        emit(PPPControlPacket(code: 8, id: bumpID(), data: d))
    }

    public func sendEchoRequest() {
        var d = Data(); d.appendBE32(magic)
        emit(PPPControlPacket(code: 9, id: bumpID(), data: d))
    }
}
