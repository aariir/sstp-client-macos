import Foundation

/// PPP CHAP (RFC 1994) with Microsoft algorithm 0x81 (MS-CHAPv2, RFC 2759).
public final class CHAPClient {
    public enum Result { case success(hlak: Data), failure(String) }

    private let userName: String
    private let password: String
    private let random: (Int) -> Data
    private var ntResponse: Data?
    private var expectedAuthenticator: String?
    public var send: ((Data) -> Void)?
    public var onResult: ((Result) -> Void)?

    public init(userName: String, password: String, random: @escaping (Int) -> Data = secureRandom) {
        self.userName = userName
        self.password = password
        self.random = random
    }

    public func receive(_ payload: Data) {
        guard let p = PPPControlPacket.parse(payload) else { return }
        switch p.code {
        case 1: handleChallenge(p)
        case 3: handleSuccess(p)
        case 4: onResult?(.failure("MS-CHAPv2 failure: " + String(decoding: p.data, as: UTF8.self)))
        default: break
        }
    }

    private func handleChallenge(_ p: PPPControlPacket) {
        guard p.data.count >= 17, p.data[p.data.startIndex] == 16 else { return }
        let authChal = Data(p.data[(p.data.startIndex + 1)..<(p.data.startIndex + 17)])
        let peerChal = random(16)
        let nt = MSCHAPv2.generateNTResponse(authenticatorChallenge: authChal, peerChallenge: peerChal,
                                             userName: userName, password: password)
        ntResponse = nt
        expectedAuthenticator = MSCHAPv2.authenticatorResponse(password: password, ntResponse: nt, peerChallenge: peerChal,
                                                               authenticatorChallenge: authChal, userName: userName)
        var value = Data([49])
        value.append(peerChal)
        value.append(Data(repeating: 0, count: 8))
        value.append(nt)
        value.append(0)
        value.append(Data(userName.utf8))
        send?(PPPControlPacket(code: 2, id: p.id, data: value).encode())
    }

    private func handleSuccess(_ p: PPPControlPacket) {
        let msg = String(decoding: p.data, as: UTF8.self)
        guard let nt = ntResponse, let expected = expectedAuthenticator else { return }
        guard msg.hasPrefix(expected) else {
            onResult?(.failure("server failed MS-CHAPv2 mutual authentication"))
            return
        }
        onResult?(.success(hlak: MSCHAPv2.clientSessionKeys(password: password, ntResponse: nt).sstpClientHLAK))
    }
}

public func secureRandom(_ n: Int) -> Data {
    var g = SystemRandomNumberGenerator()
    return Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &g) })
}
