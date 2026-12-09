import Foundation
@testable import SSTPKit

enum MSCHAPv2Tests {
    static func register() {
    // RFC 2759 section 9.2
    let user = "User", pass = "clientPass"
    let authChal = Data(hex: "5B5D7C7D7B3F2F3E3C2C602132262628")!
    let peerChal = Data(hex: "21402324255E262A28295F2B3A337C7E")!

    test("MSCHAPv2.testMD4Vectors") {
        eq(MD4.hash(Data()).hex, "31d6cfe0d16ae931b73c59d7e0c089c0")
        eq(MD4.hash(Data("abc".utf8)).hex, "a448017aaf21d8525fc10ae87aa6729d")
        eq(MD4.hash(Data("12345678901234567890123456789012345678901234567890123456789012345678901234567890".utf8)).hex,
                       "e33b4ddc9c38f2199c3e7b164fcc0536")
    }

    test("MSCHAPv2.testRFC2759") {
        let ch = MSCHAPv2.challengeHash(peerChallenge: peerChal, authenticatorChallenge: authChal, userName: user)
        eq(ch.hex, "d02e4386bce91226")
        let hash = MSCHAPv2.ntPasswordHash(pass)
        eq(hash.hex, "44ebba8d5312b8d611474411f56989ae")
        eq(MSCHAPv2.hashNtPasswordHash(hash).hex, "41c00c584bd2d91c4017a2a12fa59f3f")
        let nt = MSCHAPv2.generateNTResponse(authenticatorChallenge: authChal, peerChallenge: peerChal, userName: user, password: pass)
        eq(nt.hex, "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df")
        eq(MSCHAPv2.authenticatorResponse(password: pass, ntResponse: nt, peerChallenge: peerChal,
                                                      authenticatorChallenge: authChal, userName: user),
                       "S=407A5589115FD0D6209F510FE9C04566932CDA56")
    }

    test("MSCHAPv2.testDomainStrippedFromUserName") {
        eq(MSCHAPv2.bareUserName("CORP\\alice"), "alice")
        eq(MSCHAPv2.bareUserName("alice@corp"), "alice@corp")
    }

    test("MSCHAPv2.testMPPEKeysRFC3079") {
        eq(MSCHAPv2.mppeMagic2.count, 84)
        eq(MSCHAPv2.mppeMagic3.count, 84)
        let hh = Data(hex: "41c00c584bd2d91c4017a2a12fa59f3f")!
        let nt = Data(hex: "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df")!
        let mk = MSCHAPv2.masterKey(passwordHashHash: hh, ntResponse: nt)
        eq(mk.hex, "fdece3717a8c838cb388e527ae3cdd31")
        // RFC 3079 3.5 vectors (server perspective) ; client keys are the mirror image
        let serverSend = MSCHAPv2.asymmetricStartKey(masterKey: mk, length: 16, isSend: true, isServer: true)
        eq(serverSend.hex, "8b7cdc149b993a1ba118cb153f56dccb")
        let clientRecv = MSCHAPv2.asymmetricStartKey(masterKey: mk, length: 16, isSend: false, isServer: false)
        eq(clientRecv, serverSend)
    }
    }
}
