import Foundation

/// SSTP packet layer (MS-SSTP 2.2).
public enum SSTPMessageType: UInt16 {
    case callConnectRequest = 1, callConnectAck, callConnectNak, callConnected
    case callAbort, callDisconnect, callDisconnectAck, echoRequest, echoResponse
}

public enum SSTPAttributeID: UInt8 {
    case encapsulatedProtocolID = 1, statusInfo, cryptoBinding, cryptoBindingRequest
}

public struct SSTPAttribute: Equatable {
    public var id: UInt8
    public var value: Data
    public init(id: UInt8, value: Data) { self.id = id; self.value = value }
}

public struct SSTPControlMessage: Equatable {
    public var type: UInt16
    public var attributes: [SSTPAttribute]
    public init(type: UInt16, attributes: [SSTPAttribute] = []) { self.type = type; self.attributes = attributes }
    public var messageType: SSTPMessageType? { SSTPMessageType(rawValue: type) }

    public func attribute(_ id: SSTPAttributeID) -> Data? { attributes.first { $0.id == id.rawValue }?.value }

    public func encode() -> Data {
        var body = Data()
        body.appendBE16(type)
        body.appendBE16(UInt16(attributes.count))
        for a in attributes {
            body.append(0)
            body.append(a.id)
            body.appendBE16(UInt16(a.value.count + 4))
            body.append(a.value)
        }
        var out = Data([0x10, 0x01])
        out.appendBE16(UInt16(body.count + 4))
        out.append(body)
        return out
    }
}

public enum SSTPFrame: Equatable {
    case data(Data)
    case control(SSTPControlMessage)
}

public enum SSTPError: Error, Equatable, CustomStringConvertible {
    case malformed(String)
    case unsupportedVersion(UInt8)
    public var description: String {
        switch self {
        case .malformed(let s): return "malformed SSTP packet: \(s)"
        case .unsupportedVersion(let v): return "unsupported SSTP version \(v)"
        }
    }
}

public enum SSTPCodec {
    public static func encodeData(_ ppp: Data) -> Data {
        var out = Data([0x10, 0x00])
        out.appendBE16(UInt16(ppp.count + 4))
        out.append(ppp)
        return out
    }
}

/// Reassembles SSTP packets from the byte stream.
public struct SSTPFrameParser {
    private var buffer = Data()
    public init() {}

    public mutating func feed(_ bytes: Data) throws -> [SSTPFrame] {
        buffer.append(bytes)
        var frames: [SSTPFrame] = []
        while buffer.count >= 4 {
            let b = buffer.startIndex
            guard buffer[b] == 0x10 else { throw SSTPError.unsupportedVersion(buffer[b]) }
            let isControl = buffer[b + 1] & 0x01 != 0
            let length = Int(buffer[b + 2] & 0x0f) << 8 | Int(buffer[b + 3])
            guard length >= 4 else { throw SSTPError.malformed("length \(length)") }
            guard buffer.count >= length else { break }
            let payload = Data(buffer[(b + 4)..<(b + length)])
            buffer = Data(buffer[(b + length)...])
            frames.append(isControl ? .control(try parseControl(payload)) : .data(payload))
        }
        return frames
    }

    private func parseControl(_ p: Data) throws -> SSTPControlMessage {
        guard p.count >= 4 else { throw SSTPError.malformed("short control") }
        let type = p.be16(at: 0)
        let n = Int(p.be16(at: 2))
        var attrs: [SSTPAttribute] = []
        var off = 4
        for _ in 0..<n {
            guard p.count >= off + 4 else { throw SSTPError.malformed("short attribute") }
            let id = p[p.startIndex + off + 1]
            let len = Int(p.be16(at: off + 2))
            guard len >= 4, p.count >= off + len else { throw SSTPError.malformed("attribute length") }
            attrs.append(SSTPAttribute(id: id, value: Data(p[(p.startIndex + off + 4)..<(p.startIndex + off + len)])))
            off += len
        }
        return SSTPControlMessage(type: type, attributes: attrs)
    }
}

extension Data {
    mutating func appendBE16(_ v: UInt16) { append(UInt8(v >> 8)); append(UInt8(v & 0xff)) }
    mutating func appendBE32(_ v: UInt32) { for s in [24, 16, 8, 0] { append(UInt8((v >> UInt32(s)) & 0xff)) } }
    func be16(at i: Int) -> UInt16 { UInt16(self[startIndex + i]) << 8 | UInt16(self[startIndex + i + 1]) }
    func be32(at i: Int) -> UInt32 { UInt32(be16(at: i)) << 16 | UInt32(be16(at: i + 2)) }
}
