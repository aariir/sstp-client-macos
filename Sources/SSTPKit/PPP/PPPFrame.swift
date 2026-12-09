import Foundation

public enum PPPProtocol {
    public static let ipv4: UInt16 = 0x0021
    public static let ipv6: UInt16 = 0x0057
    public static let ipcp: UInt16 = 0x8021
    public static let ccp: UInt16 = 0x80FD
    public static let lcp: UInt16 = 0xC021
    public static let pap: UInt16 = 0xC023
    public static let chap: UInt16 = 0xC223
    public static let eap: UInt16 = 0xC227
}

/// PPP frames as carried in SSTP data packets (RFC 1661, no HDLC flags/FCS).
public enum PPPFrame {
    public static func encode(protocol proto: UInt16, payload: Data) -> Data {
        var d = Data([0xff, 0x03])
        d.appendBE16(proto)
        d.append(payload)
        return d
    }

    /// Accepts frames with or without address/control and with compressed protocol fields.
    public static func decode(_ frame: Data) -> (proto: UInt16, payload: Data)? {
        var f = Data(frame)
        if f.count >= 2, f[0] == 0xff, f[1] == 0x03 { f = f.dropFirst(2) }
        guard let first = f.first else { return nil }
        if first & 0x01 == 1 { return (UInt16(first), Data(f.dropFirst())) }
        guard f.count >= 2 else { return nil }
        return (UInt16(first) << 8 | UInt16(f[f.startIndex + 1]), Data(f.dropFirst(2)))
    }
}

public struct PPPOption: Equatable {
    public var type: UInt8
    public var data: Data
    public init(_ type: UInt8, _ data: Data = Data()) { self.type = type; self.data = data }

    public static func encode(_ opts: [PPPOption]) -> Data {
        var d = Data()
        for o in opts { d.append(o.type); d.append(UInt8(o.data.count + 2)); d.append(o.data) }
        return d
    }

    public static func parse(_ d: Data) -> [PPPOption]? {
        var out: [PPPOption] = []
        var i = d.startIndex
        while i < d.endIndex {
            guard d.endIndex - i >= 2 else { return nil }
            let len = Int(d[i + 1])
            guard len >= 2, i + len <= d.endIndex else { return nil }
            out.append(PPPOption(d[i], Data(d[(i + 2)..<(i + len)])))
            i += len
        }
        return out
    }
}

/// Code/identifier/length envelope shared by LCP, IPCP, CHAP and EAP.
public struct PPPControlPacket: Equatable {
    public var code: UInt8
    public var id: UInt8
    public var data: Data
    public init(code: UInt8, id: UInt8, data: Data = Data()) { self.code = code; self.id = id; self.data = data }

    public func encode() -> Data {
        var d = Data([code, id])
        d.appendBE16(UInt16(data.count + 4))
        d.append(data)
        return d
    }

    public static func parse(_ d: Data) -> PPPControlPacket? {
        guard d.count >= 4 else { return nil }
        let len = Int(d.be16(at: 2))
        guard len >= 4, len <= d.count else { return nil }
        return PPPControlPacket(code: d[d.startIndex], id: d[d.startIndex + 1], data: Data(d[(d.startIndex + 4)..<(d.startIndex + len)]))
    }
}
