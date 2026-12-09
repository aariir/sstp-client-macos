import Foundation

/// MS-PEAP cryptobinding (3.1.5.5) and key management (3.1.5.7), PEAPv0 flavour.
public enum PEAPCryptobinding {
    public static let tlvType: UInt16 = 12
    public static let tlvValueLength = 56

    /// MS-PEAP PRF+ for version 0: Tn = HMAC-SHA1(K, T(n-1) | S | n | 0x00 | 0x00).
    static func prfPlus(key: Data, seed: Data, length: Int) -> Data {
        var out = Data(), t = Data()
        var n: UInt8 = 1
        while out.count < length {
            t = CryptoBinding.hmac(sha256: false, key: key, data: t + seed + Data([n, 0, 0]))
            out.append(t)
            n &+= 1
        }
        return out.prefix(length)
    }

    /// `tunnelKey`: PRF(master, "client EAP encryption") output (>= 40 bytes); `isk`: inner session key (32 bytes).
    public static func deriveIPMKAndCMK(tunnelKey: Data, isk: Data) -> (ipmk: Data, cmk: Data) {
        let seed = Data("Inner Methods Compound Keys".utf8) + CryptoBinding.normalizeHLAK(isk)
        let out = prfPlus(key: tunnelKey.prefix(40), seed: seed, length: 60)
        return (Data(out.prefix(40)), Data(out[40..<60]))
    }

    /// Compound Session Key; the first 64 bytes are the peer's MPPE Send | Recv keys (the EAP MSK).
    public static func compoundSessionKey(ipmk: Data) -> Data {
        prfPlus(key: ipmk, seed: Data("Session Key Generating Function".utf8) + Data([0]), length: 128)
    }

    /// Peer ISK = InnerMPPESendKey | InnerMPPERecvKey, truncated/padded to 32 bytes.
    public static func isk(inner: MSCHAPv2.SessionKeys?, swapped: Bool) -> Data {
        guard let k = inner else { return Data(repeating: 0, count: 32) }
        return CryptoBinding.normalizeHLAK(swapped ? k.masterReceiveKey + k.masterSendKey : k.masterSendKey + k.masterReceiveKey)
    }

    /// The 60-byte TLV (header + 56-byte value). `mac` must be 20 bytes (zeros when computing).
    public static func tlv(subType: UInt8, nonce: Data, mac: Data) -> Data {
        var d = Data()
        d.appendBE16(tlvType)
        d.appendBE16(UInt16(tlvValueLength))
        d.append(contentsOf: [0, 0, 0, subType])
        d.append(nonce)
        d.append(mac)
        return d
    }

    public static func compoundMAC(cmk: Data, tlvWithZeroMAC: Data, outerTLVData: Data) -> Data {
        CryptoBinding.hmac(sha256: false, key: cmk, data: tlvWithZeroMAC + Data([EAPType.peap]) + outerTLVData)
    }

    public struct Request { public let nonce: Data; public let mac: Data; public let raw: Data }

    /// Extracts the cryptobinding TLV request from an EAP-TLV Extensions body, if any.
    public static func parseRequest(in body: Data) -> Request? {
        var i = body.startIndex
        while i + 4 <= body.endIndex {
            let o = i - body.startIndex
            let t = body.be16(at: o) & 0x3fff, l = Int(body.be16(at: o + 2))
            if t == tlvType, l == tlvValueLength, i + 4 + l <= body.endIndex {
                let v = Data(body[(i + 4)..<(i + 4 + l)])
                guard v[v.startIndex + 3] == 0 else { return nil }
                return Request(nonce: Data(v[(v.startIndex + 4)..<(v.startIndex + 36)]),
                               mac: Data(v[(v.startIndex + 36)..<(v.startIndex + 56)]),
                               raw: Data(body[i..<(i + 4 + l)]))
            }
            i += 4 + l
        }
        return nil
    }

    public static func tlvTypes(in body: Data) -> [UInt16] {
        var out: [UInt16] = [], i = body.startIndex
        while i + 4 <= body.endIndex {
            let o = i - body.startIndex
            out.append(body.be16(at: o) & 0x3fff)
            i += 4 + Int(body.be16(at: o + 2))
        }
        return out
    }
}
