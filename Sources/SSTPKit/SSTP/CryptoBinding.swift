import Foundation
import CryptoKit

/// SSTP crypto binding (MS-SSTP 3.2.5.2).
/// Experimental HLAK derivations for diagnosing interoperability; `.standard` is per MS-SSTP.
public enum HLAKVariant: String {
    /// `swap16` exchanges the two 16-byte halves of the first 32 bytes (MS-CHAPv2 send|recv vs recv|send).
    case standard, swapped, second, swap16

    func apply(_ key: Data) -> Data {
        if self == .swap16, key.count >= 32 {
            let s = key.startIndex
            return key[(s + 16)..<(s + 32)] + key[s..<(s + 16)] + key.dropFirst(32)
        }
        guard key.count >= 64 else { return key }
        switch self {
        case .swap16: return key
        case .standard: return key
        case .swapped: return key[(key.startIndex + 32)..<(key.startIndex + 64)] + key[key.startIndex..<(key.startIndex + 32)]
        case .second: return Data(key[(key.startIndex + 32)..<(key.startIndex + 64)])
        }
    }
}

public enum CryptoBinding {
    public static let hashSHA1: UInt8 = 0x01
    public static let hashSHA256: UInt8 = 0x02
    public static func sha1Hex(_ d: Data) -> String { Data(Insecure.SHA1.hash(data: d)).hex }
    public static func sha256Hex(_ d: Data) -> String { Data(SHA256.hash(data: d)).hex }
    static let cmkSeed = Data("SSTP inner method derived CMK".utf8)

    /// Picks the strongest hash protocol the server offered in its bitmask.
    public static func chooseHash(serverBitmask: UInt8) -> UInt8? {
        if serverBitmask & hashSHA256 != 0 { return hashSHA256 }
        if serverBitmask & hashSHA1 != 0 { return hashSHA1 }
        return nil
    }

    public static func hmac(sha256: Bool, key: Data, data: Data) -> Data {
        let k = SymmetricKey(data: key)
        if sha256 { return Data(HMAC<SHA256>.authenticationCode(for: data, using: k)) }
        return Data(HMAC<Insecure.SHA1>.authenticationCode(for: data, using: k))
    }

    /// PRF+ from IKEv2 with a little-endian 16-bit output length in the input (MS-SSTP).
    public static func prfPlus(sha256: Bool, key: Data, seed: Data, length: Int) -> Data {
        var out = Data()
        var t = Data()
        var counter: UInt8 = 1
        let lenLE = Data([UInt8(length & 0xff), UInt8((length >> 8) & 0xff)])
        while out.count < length {
            t = hmac(sha256: sha256, key: key, data: t + seed + lenLE + Data([counter]))
            out.append(t)
            counter &+= 1
        }
        return out.prefix(length)
    }

    /// HLAK normalisation: truncate to / zero-pad to 32 bytes.
    public static func normalizeHLAK(_ key: Data) -> Data {
        if key.count >= 32 { return key.prefix(32) }
        return key + Data(repeating: 0, count: 32 - key.count)
    }

    public static func compoundMACKey(hlak: Data, sha256: Bool) -> Data {
        prfPlus(sha256: sha256, key: normalizeHLAK(hlak), seed: cmkSeed, length: sha256 ? 32 : 20)
    }

    /// Builds the complete CALL_CONNECTED packet including the Compound MAC.
    public static func buildCallConnected(nonce: Data, serverCertificateDER: Data,
                                          hashProtocol: UInt8, hlak: Data) -> Data {
        let sha256 = hashProtocol == hashSHA256
        let certHash: Data = sha256 ? Data(SHA256.hash(data: serverCertificateDER))
                                    : Data(Insecure.SHA1.hash(data: serverCertificateDER))
        func value(mac: Data) -> Data {
            var v = Data([0, 0, 0, hashProtocol])
            v.append(nonce)
            v.append(certHash + Data(repeating: 0, count: 32 - certHash.count))
            v.append(mac + Data(repeating: 0, count: 32 - mac.count))
            return v
        }
        func packet(mac: Data) -> Data {
            SSTPControlMessage(type: SSTPMessageType.callConnected.rawValue,
                               attributes: [SSTPAttribute(id: SSTPAttributeID.cryptoBinding.rawValue, value: value(mac: mac))]).encode()
        }
        let cmk = compoundMACKey(hlak: hlak, sha256: sha256)
        let mac = hmac(sha256: sha256, key: cmk, data: packet(mac: Data()))
        return packet(mac: mac)
    }
}
