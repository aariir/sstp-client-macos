import Foundation
import CommonCrypto
import CryptoKit

extension Data {
    public var hex: String { map { String(format: "%02x", $0) }.joined() }

    public init?(hex: String) {
        let s = hex.filter { !$0.isWhitespace }
        guard s.count % 2 == 0 else { return nil }
        var d = Data()
        var idx = s.startIndex
        while idx < s.endIndex {
            let n = s.index(idx, offsetBy: 2)
            guard let b = UInt8(s[idx..<n], radix: 16) else { return nil }
            d.append(b)
            idx = n
        }
        self = d
    }
}

func sha1(_ parts: Data...) -> Data {
    var h = Insecure.SHA1()
    for p in parts { h.update(data: p) }
    return Data(h.finalize())
}

/// MS-CHAPv2 (RFC 2759) and the MPPE key derivation of RFC 3079.
public enum MSCHAPv2 {
    static let magic1 = Data("Magic server to client signing constant".utf8)
    static let magic2 = Data("Pad to make it do more than one iteration".utf8)
    static let mppeMagic1 = Data("This is the MPPE Master Key".utf8)
    static let mppeMagic2 = Data("On the client side, this is the send key; on the server side, it is the receive key.".utf8)
    static let mppeMagic3 = Data("On the client side, this is the receive key; on the server side, it is the send key.".utf8)

    /// Strips a `DOMAIN\` prefix; RFC 2759 hashes only the bare user name.
    public static func bareUserName(_ name: String) -> String {
        if let i = name.lastIndex(of: "\\") { return String(name[name.index(after: i)...]) }
        return name
    }

    public static func ntPasswordHash(_ password: String) -> Data {
        var utf16 = Data()
        for u in password.utf16 { utf16.append(UInt8(u & 0xff)); utf16.append(UInt8(u >> 8)) }
        return MD4.hash(utf16)
    }

    public static func hashNtPasswordHash(_ hash: Data) -> Data { MD4.hash(hash) }

    public static func challengeHash(peerChallenge: Data, authenticatorChallenge: Data, userName: String) -> Data {
        sha1(peerChallenge, authenticatorChallenge, Data(bareUserName(userName).utf8)).prefix(8)
    }

    public static func ntResponse(challenge: Data, passwordHash: Data) -> Data {
        var padded = passwordHash
        padded.append(Data(repeating: 0, count: 21 - padded.count))
        var out = Data()
        for i in 0..<3 {
            out.append(desEncrypt(key7: padded[(i * 7)..<(i * 7 + 7)], block: challenge))
        }
        return out
    }

    public static func generateNTResponse(authenticatorChallenge: Data, peerChallenge: Data,
                                          userName: String, password: String) -> Data {
        let ch = challengeHash(peerChallenge: peerChallenge, authenticatorChallenge: authenticatorChallenge, userName: userName)
        return ntResponse(challenge: ch, passwordHash: ntPasswordHash(password))
    }

    /// Returns "S=<40 hex upper>" expected from the server in the Success packet.
    public static func authenticatorResponse(password: String, ntResponse: Data, peerChallenge: Data,
                                             authenticatorChallenge: Data, userName: String) -> String {
        let hh = hashNtPasswordHash(ntPasswordHash(password))
        let digest = sha1(hh, ntResponse, magic1)
        let ch = challengeHash(peerChallenge: peerChallenge, authenticatorChallenge: authenticatorChallenge, userName: userName)
        let final = sha1(digest, ch, magic2)
        return "S=" + final.hex.uppercased()
    }

    // MARK: RFC 3079 section 3

    public static func masterKey(passwordHashHash: Data, ntResponse: Data) -> Data {
        sha1(passwordHashHash, ntResponse, mppeMagic1).prefix(16)
    }

    public static func asymmetricStartKey(masterKey: Data, length: Int, isSend: Bool, isServer: Bool) -> Data {
        let magic = (isSend == isServer) ? mppeMagic3 : mppeMagic2
        return sha1(masterKey, Data(repeating: 0, count: 40), magic, Data(repeating: 0xf2, count: 40)).prefix(length)
    }

    public struct SessionKeys: Equatable {
        public let masterSendKey: Data
        public let masterReceiveKey: Data
        /// SSTP client HLAK = MasterSendKey | MasterReceiveKey (MS-SSTP 3.2.5.2.2).
        public var sstpClientHLAK: Data { masterSendKey + masterReceiveKey }
    }

    public static func clientSessionKeys(password: String, ntResponse: Data) -> SessionKeys {
        let hh = hashNtPasswordHash(ntPasswordHash(password))
        let mk = masterKey(passwordHashHash: hh, ntResponse: ntResponse)
        return SessionKeys(
            masterSendKey: asymmetricStartKey(masterKey: mk, length: 16, isSend: true, isServer: false),
            masterReceiveKey: asymmetricStartKey(masterKey: mk, length: 16, isSend: false, isServer: false))
    }

    // MARK: DES

    /// Expands a 7-byte key into an 8-byte DES key with (ignored) parity bits.
    static func desKey(from k: Data) -> Data {
        let b = [UInt8](k)
        var o = [UInt8](repeating: 0, count: 8)
        o[0] = b[0] & 0xfe
        o[1] = (b[0] << 7) | (b[1] >> 1)
        o[2] = (b[1] << 6) | (b[2] >> 2)
        o[3] = (b[2] << 5) | (b[3] >> 3)
        o[4] = (b[3] << 4) | (b[4] >> 4)
        o[5] = (b[4] << 3) | (b[5] >> 5)
        o[6] = (b[5] << 2) | (b[6] >> 6)
        o[7] = b[6] << 1
        return Data(o)
    }

    static func desEncrypt(key7: Data, block: Data) -> Data {
        let key = desKey(from: Data(key7))
        var out = [UInt8](repeating: 0, count: 16)
        var moved = 0
        let status = key.withUnsafeBytes { kp in
            block.withUnsafeBytes { bp in
                CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmDES), CCOptions(kCCOptionECBMode),
                        kp.baseAddress, 8, nil, bp.baseAddress, 8, &out, 16, &moved)
            }
        }
        precondition(status == kCCSuccess, "DES failed")
        return Data(out.prefix(8))
    }
}
