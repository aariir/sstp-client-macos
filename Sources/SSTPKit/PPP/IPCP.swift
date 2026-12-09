import Foundation

public struct IPv4Address: Equatable, CustomStringConvertible {
    public var bytes: [UInt8]
    public init(_ b: [UInt8]) { precondition(b.count == 4); bytes = b }
    public init?(data: Data) { guard data.count == 4 else { return nil }; bytes = [UInt8](data) }
    public static let zero = IPv4Address([0, 0, 0, 0])
    public var isZero: Bool { bytes == [0, 0, 0, 0] }
    public var data: Data { Data(bytes) }
    public var description: String { bytes.map(String.init).joined(separator: ".") }
}

public struct IPConfig: Equatable {
    public var address: IPv4Address
    public var peerAddress: IPv4Address
    public var dns: [IPv4Address]
    public var mtu: Int
}

public final class IPCP: ControlProtocol {
    public static let optAddress: UInt8 = 3, optPrimaryDNS: UInt8 = 0x81, optSecondaryDNS: UInt8 = 0x83

    public private(set) var address = IPv4Address.zero
    public private(set) var peerAddress = IPv4Address.zero
    public private(set) var dns1: IPv4Address? = .zero
    public private(set) var dns2: IPv4Address? = .zero

    public init() { super.init(protocolNumber: PPPProtocol.ipcp) }

    public var config: IPConfig {
        IPConfig(address: address, peerAddress: peerAddress,
                 dns: [dns1, dns2].compactMap { $0 }.filter { !$0.isZero }, mtu: 1400)
    }

    public override func buildRequest() -> [PPPOption] {
        var o = [PPPOption(Self.optAddress, address.data)]
        if let d = dns1 { o.append(PPPOption(Self.optPrimaryDNS, d.data)) }
        if let d = dns2 { o.append(PPPOption(Self.optSecondaryDNS, d.data)) }
        return o
    }

    public override func peerNaked(_ options: [PPPOption]) {
        for o in options {
            guard let a = IPv4Address(data: o.data) else { continue }
            switch o.type {
            case Self.optAddress: address = a
            case Self.optPrimaryDNS: dns1 = a
            case Self.optSecondaryDNS: dns2 = a
            default: break
            }
        }
    }

    public override func peerRejected(_ options: [PPPOption]) {
        for o in options {
            if o.type == Self.optPrimaryDNS { dns1 = nil }
            if o.type == Self.optSecondaryDNS { dns2 = nil }
        }
    }

    public override func evaluate(peerRequest: [PPPOption]) -> Verdict {
        let bad = peerRequest.filter { $0.type != Self.optAddress || $0.data.count != 4 }
        return bad.isEmpty ? .ack : .reject(bad)
    }

    public override func peerRequestAccepted(_ options: [PPPOption]) {
        for o in options where o.type == Self.optAddress {
            if let a = IPv4Address(data: o.data) { peerAddress = a }
        }
    }
}
