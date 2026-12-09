import Foundation

/// EAP-MSCHAPv2 (type 26): used standalone and as the PEAP inner method.
public final class EAPMSCHAPv2Method: EAPMethod {
    public let type = EAPType.mschapv2
    public private(set) var msk: Data?
    /// 16-byte keys derived per RFC 3079 once the server proves itself.
    public private(set) var sessionKeys: MSCHAPv2.SessionKeys?
    public private(set) var succeeded = false
    private let context: EAPContext
    private var ntResponse: Data?
    private var expected: String?

    public init(context: EAPContext) { self.context = context }

    public func process(request body: Data, id: UInt8, completion: @escaping (EAPMethodResult) -> Void) {
        guard body.count >= 4 else { return completion(.failure("short EAP-MSCHAPv2 packet")) }
        let b = body.startIndex
        let opcode = body[b], msID = body[b + 1]
        let user = context.credentials.userName, pass = context.credentials.password
        switch opcode {
        case 1:
            guard body.count >= 21, body[b + 4] == 16 else { return completion(.failure("bad MSCHAPv2 challenge")) }
            let authChal = Data(body[(b + 5)..<(b + 21)])
            let peerChal = context.random(16)
            let nt = MSCHAPv2.generateNTResponse(authenticatorChallenge: authChal, peerChallenge: peerChal, userName: user, password: pass)
            ntResponse = nt
            expected = MSCHAPv2.authenticatorResponse(password: pass, ntResponse: nt, peerChallenge: peerChal,
                                                      authenticatorChallenge: authChal, userName: user)
            var v = Data([49]); v.append(peerChal); v.append(Data(repeating: 0, count: 8)); v.append(nt); v.append(0)
            v.append(Data(user.utf8))
            var out = Data([2, msID]); out.appendBE16(UInt16(v.count + 4)); out.append(v)
            completion(.response(out))
        case 3:
            let msg = String(decoding: body.dropFirst(4), as: UTF8.self)
            guard let nt = ntResponse, let e = expected, msg.hasPrefix(e) else {
                return completion(.failure("EAP-MSCHAPv2: server authenticator response invalid"))
            }
            succeeded = true
            let keys = MSCHAPv2.clientSessionKeys(password: pass, ntResponse: nt)
            sessionKeys = keys
            // Peer-side MSK as in RFC 3079 / draft-kamath-pppext-eap-mschapv2: the server's MasterReceiveKey|MasterSendKey
            // (hostapd), which is the peer's MasterSendKey|MasterReceiveKey, then 32 zero octets. Same order as plain MS-CHAPv2 HLAK.
            msk = keys.masterSendKey + keys.masterReceiveKey + Data(repeating: 0, count: 32)
            context.debug("EAP-MSCHAPv2 key source: eap-mschapv2 (peer MasterSendKey|MasterReceiveKey|zeros)")
            completion(.response(Data([3])))
        case 4:
            let msg = String(decoding: body.dropFirst(4), as: UTF8.self)
            completion(.failure("EAP-MSCHAPv2 failure: \(msg)"))
        default:
            completion(.failure("unexpected EAP-MSCHAPv2 opcode \(opcode)"))
        }
    }
}

/// EAP-GTC (type 6, RFC 3748 5.6): prompt text in, user's answer out. This is the OTP / token hook.
public final class EAPGTCMethod: EAPMethod {
    public let type = EAPType.gtc
    public let msk: Data? = nil
    private let context: EAPContext
    public init(context: EAPContext) { self.context = context }

    public func process(request body: Data, id: UInt8, completion: @escaping (EAPMethodResult) -> Void) {
        let prompt = String(decoding: body, as: UTF8.self)
        context.challengeHandler(prompt) { answer in
            if let answer { completion(.response(Data(answer.utf8))) } else { completion(.failure("authentication cancelled")) }
        }
    }
}
