import Foundation
import CommonCrypto
import CryptoKit
import Security

/// A deliberately small TLS 1.2 client used only to carry PEAP inside EAP.
///
/// Why not SecureTransport/Network.framework: PEAP needs the TLS master secret to derive the EAP MSK
/// (which feeds the SSTP crypto binding), and Apple's TLS stacks do not export it for a custom byte
/// transport. Supported: TLS 1.2, RSA key exchange, AES-CBC with HMAC-SHA1/SHA256.
/// Not supported: ECDHE/GCM, session resumption, client certificates (EAP-TLS).
public final class TLSClient {
    public enum TLSError: Error, CustomStringConvertible {
        case protocolError(String)
        case alert(UInt8)
        case certificateRejected(String)
        public var description: String {
            switch self {
            case .protocolError(let s): return "TLS protocol error: \(s)"
            case .alert(let a): return "TLS alert \(a)"
            case .certificateRejected(let s): return "TLS server certificate rejected: \(s)"
            }
        }
    }

    struct Suite { let id: UInt16; let keyLen: Int; let macLen: Int; let sha256MAC: Bool }
    static let suites = [
        Suite(id: 0x003C, keyLen: 16, macLen: 32, sha256MAC: true),
        Suite(id: 0x003D, keyLen: 32, macLen: 32, sha256MAC: true),
        Suite(id: 0x002F, keyLen: 16, macLen: 20, sha256MAC: false),
        Suite(id: 0x0035, keyLen: 32, macLen: 20, sha256MAC: false),
    ]

    private enum HS {
        static let clientHello: UInt8 = 1, serverHello: UInt8 = 2, certificate: UInt8 = 11
        static let serverKeyExchange: UInt8 = 12, certificateRequest: UInt8 = 13, serverHelloDone: UInt8 = 14
        static let clientKeyExchange: UInt8 = 16, finished: UInt8 = 20
    }

    struct CipherState {
        var suite: Suite
        var macKey: Data
        var key: Data
        var seq: UInt64 = 0
    }

    public private(set) var isEstablished = false
    /// Diagnostics (secret-free): negotiated cipher suite id and the session id length echoed by the server.
    public var negotiatedSuiteID: UInt16? { suite?.id }
    public private(set) var serverSessionIDLength = 0
    /// NSS key-log line ("CLIENT_RANDOM <hex> <master secret>") for comparing derivations with OpenSSL. SECRET.
    public var keyLogLine: String { "CLIENT_RANDOM \(clientRandom.hex) \(masterSecret.hex)" }
    var masterSecretForTesting: Data { masterSecret }
    var clientRandomForTesting: Data { clientRandom }
    public private(set) var serverCertificates: [Data] = []
    /// Return false to abort the handshake. Receives the DER chain, leaf first.
    public var certificateValidator: (([Data]) -> Result<Void, TLSError>)?

    private let random: (Int) -> Data
    private var inbound = Data()
    private var handshakeBuffer = Data()
    static let maxHandshakeMessage = 128 * 1024
    private var transcript = Data()
    private var clientRandom = Data(), serverRandom = Data()
    private var suite: Suite?
    private var masterSecret = Data()
    private var readState: CipherState?
    private var pendingServerState: CipherState?
    private var writeState: CipherState?
    private var certRequested = false
    private var expectingServerFinished = false
    private var serverHelloDone = false
    private var sentClientHello = false

    public init(random: @escaping (Int) -> Data = secureRandom) { self.random = random }

    // MARK: PRF

    static func pHash(secret: Data, seed: Data, length: Int) -> Data {
        let key = SymmetricKey(data: secret)
        var out = Data()
        var a = seed
        while out.count < length {
            a = Data(HMAC<SHA256>.authenticationCode(for: a, using: key))
            out.append(Data(HMAC<SHA256>.authenticationCode(for: a + seed, using: key)))
        }
        return out.prefix(length)
    }

    /// TLS 1.2 PRF (RFC 5246 section 5).
    public static func prf(secret: Data, label: String, seed: Data, length: Int) -> Data {
        pHash(secret: secret, seed: Data(label.utf8) + seed, length: length)
    }

    /// RFC 5705 keying material export; PEAP uses label "client EAP encryption".
    public func exportKeyingMaterial(label: String, length: Int) -> Data? {
        guard isEstablished else { return nil }
        return Self.prf(secret: masterSecret, label: label, seed: clientRandom + serverRandom, length: length)
    }

    // MARK: handshake

    public func start() -> Data {
        sentClientHello = true
        clientRandom = random(32)
        var body = Data([0x03, 0x03])
        body.append(clientRandom)
        body.append(0)
        body.appendBE16(UInt16(Self.suites.count * 2))
        for s in Self.suites { body.appendBE16(s.id) }
        body.append(contentsOf: [1, 0])
        var ext = Data()
        ext.appendBE16(0x000d); ext.appendBE16(8); ext.appendBE16(6)
        ext.append(contentsOf: [0x04, 0x01, 0x05, 0x01, 0x02, 0x01]) // rsa_pkcs1 sha256/sha384/sha1
        ext.appendBE16(0xff01); ext.appendBE16(1); ext.append(0)       // renegotiation_info (empty)
        body.appendBE16(UInt16(ext.count))
        body.append(ext)
        return record(type: 22, version: 0x0301, handshake(HS.clientHello, body, outbound: true))
    }

    /// Consumes bytes received from the server. Returns bytes to send back and decrypted application data.
    public func receive(_ bytes: Data) throws -> (out: Data, appData: Data) {
        inbound.append(bytes)
        var out = Data(), app = Data()
        while inbound.count >= 5 {
            let len = Int(inbound.be16(at: 3))
            guard inbound.count >= 5 + len else { break }
            let type = inbound[inbound.startIndex]
            var fragment = Data(inbound[(inbound.startIndex + 5)..<(inbound.startIndex + 5 + len)])
            let header = Data(inbound.prefix(5))
            inbound = Data(inbound.dropFirst(5 + len))
            if var rs = readState, type != 20 {
                fragment = try Self.decrypt(&rs, type: type, version: header.subdata(in: 1..<3), fragment)
                readState = rs
            }
            switch type {
            case 22:
                handshakeBuffer.append(fragment)
                out.append(try processHandshake())
            case 20:
                guard suite != nil, pendingServerState != nil, fragment == Data([1]) else { throw TLSError.protocolError("unexpected ChangeCipherSpec") }
                readState = pendingServerState
                expectingServerFinished = true
            case 21:
                guard fragment.count >= 2 else { throw TLSError.protocolError("short alert") }
                if fragment[fragment.startIndex + 1] == 0 { continue }
                throw TLSError.alert(fragment[fragment.startIndex + 1])
            case 23:
                guard isEstablished else { throw TLSError.protocolError("application data before handshake end") }
                app.append(fragment)
            default:
                throw TLSError.protocolError("unknown record type \(type)")
            }
        }
        return (out, app)
    }

    public func encrypt(applicationData: Data) throws -> Data {
        guard isEstablished, var ws = writeState else { throw TLSError.protocolError("not established") }
        var out = Data()
        var rest = applicationData
        repeat {
            let chunk = rest.prefix(16384)
            rest = rest.dropFirst(chunk.count)
            out.append(record(type: 23, version: 0x0303, try Self.encrypt(&ws, type: 23, plaintext: Data(chunk), random: random)))
        } while !rest.isEmpty
        writeState = ws
        return out
    }

    private func processHandshake() throws -> Data {
        var out = Data()
        while handshakeBuffer.count >= 4 {
            let b = handshakeBuffer.startIndex
            let type = handshakeBuffer[b]
            let len = Int(handshakeBuffer[b + 1]) << 16 | Int(handshakeBuffer[b + 2]) << 8 | Int(handshakeBuffer[b + 3])
            guard len <= Self.maxHandshakeMessage else { throw TLSError.protocolError("handshake message too large (\(len) bytes)") }
            guard handshakeBuffer.count >= 4 + len else { break }
            let msg = Data(handshakeBuffer.prefix(4 + len))
            let body = Data(msg.dropFirst(4))
            handshakeBuffer = Data(handshakeBuffer.dropFirst(4 + len))
            if type == HS.finished {
                try verifyServerFinished(body)
                transcript.append(msg)
                continue
            }
            transcript.append(msg)
            switch type {
            case HS.serverHello: try parseServerHello(body)
            case HS.certificate: try parseCertificate(body)
            case HS.certificateRequest: certRequested = true
            case HS.serverKeyExchange: throw TLSError.protocolError("server selected a key exchange this client does not support (ECDHE)")
            case HS.serverHelloDone:
                serverHelloDone = true
                out.append(try clientFlight())
            default:
                throw TLSError.protocolError("unexpected handshake message \(type)")
            }
        }
        return out
    }

    private func parseServerHello(_ b: Data) throws {
        guard b.count >= 38 else { throw TLSError.protocolError("short ServerHello") }
        guard b.be16(at: 0) == 0x0303 else { throw TLSError.protocolError("server did not negotiate TLS 1.2") }
        serverRandom = Data(b[(b.startIndex + 2)..<(b.startIndex + 34)])
        let sidLen = Int(b[b.startIndex + 34])
        serverSessionIDLength = sidLen
        guard b.count >= 35 + sidLen + 3 else { throw TLSError.protocolError("short ServerHello") }
        let id = b.be16(at: 35 + sidLen)
        guard let s = Self.suites.first(where: { $0.id == id }) else {
            throw TLSError.protocolError("server chose unsupported cipher suite 0x\(String(id, radix: 16))")
        }
        suite = s
    }

    private func parseCertificate(_ b: Data) throws {
        guard b.count >= 3 else { throw TLSError.protocolError("short Certificate") }
        var i = 3
        var certs: [Data] = []
        while i + 3 <= b.count {
            let l = Int(b[b.startIndex + i]) << 16 | Int(b[b.startIndex + i + 1]) << 8 | Int(b[b.startIndex + i + 2])
            i += 3
            guard i + l <= b.count else { throw TLSError.protocolError("bad certificate length") }
            certs.append(Data(b[(b.startIndex + i)..<(b.startIndex + i + l)]))
            i += l
        }
        guard !certs.isEmpty else { throw TLSError.protocolError("server sent no certificate") }
        serverCertificates = certs
        if let v = certificateValidator, case .failure(let e) = v(certs) { throw e }
    }

    private func clientFlight() throws -> Data {
        guard let suite, let leaf = serverCertificates.first,
              let cert = SecCertificateCreateWithData(nil, leaf as CFData), let pub = SecCertificateCopyKey(cert) else {
            throw TLSError.protocolError("cannot read server public key")
        }
        var out = Data()
        var flight = Data()
        if certRequested { flight.append(handshake(11, Data([0, 0, 0]), outbound: true)) }

        let premaster = Data([0x03, 0x03]) + random(46)
        var err: Unmanaged<CFError>?
        guard let enc = SecKeyCreateEncryptedData(pub, .rsaEncryptionPKCS1, premaster as CFData, &err) as Data? else {
            throw TLSError.protocolError("RSA encryption failed: \(String(describing: err?.takeRetainedValue()))")
        }
        var cke = Data(); cke.appendBE16(UInt16(enc.count)); cke.append(enc)
        flight.append(handshake(HS.clientKeyExchange, cke, outbound: true))
        out.append(record(type: 22, version: 0x0303, flight))

        masterSecret = Self.prf(secret: premaster, label: "master secret", seed: clientRandom + serverRandom, length: 48)
        out.append(record(type: 20, version: 0x0303, Data([1])))
        let kb = deriveKeys(suite)
        pendingServerState = kb.server
        let verify = Self.prf(secret: masterSecret, label: "client finished",
                              seed: Data(SHA256.hash(data: transcript)), length: 12)
        let fin = handshake(HS.finished, verify, outbound: true)
        var ws = kb.client
        out.append(record(type: 22, version: 0x0303, try Self.encrypt(&ws, type: 22, plaintext: fin, random: random)))
        writeState = ws
        return out
    }

    private func deriveKeys(_ s: Suite) -> (client: CipherState, server: CipherState) {
        let kb = Self.prf(secret: masterSecret, label: "key expansion", seed: serverRandom + clientRandom,
                          length: 2 * s.macLen + 2 * s.keyLen)
        var i = kb.startIndex
        func take(_ n: Int) -> Data { defer { i += n }; return Data(kb[i..<(i + n)]) }
        let cm = take(s.macLen), sm = take(s.macLen), ck = take(s.keyLen), sk = take(s.keyLen)
        return (CipherState(suite: s, macKey: cm, key: ck), CipherState(suite: s, macKey: sm, key: sk))
    }

    private static func mac(_ s: CipherState, seq: UInt64, type: UInt8, version: Data, payload: Data) -> Data {
        var m = Data()
        for sh in stride(from: 56, through: 0, by: -8) { m.append(UInt8((seq >> UInt64(sh)) & 0xff)) }
        m.append(type); m.append(version)
        m.appendBE16(UInt16(payload.count)); m.append(payload)
        return CryptoBinding.hmac(sha256: s.suite.sha256MAC, key: s.macKey, data: m)
    }

    private static func aes(encrypt: Bool, key: Data, iv: Data, _ input: Data) -> Data? {
        var out = [UInt8](repeating: 0, count: input.count + 16)
        var moved = 0
        let st = key.withUnsafeBytes { kp in iv.withUnsafeBytes { ip in input.withUnsafeBytes { dp in
            CCCrypt(CCOperation(encrypt ? kCCEncrypt : kCCDecrypt), CCAlgorithm(kCCAlgorithmAES), 0,
                    kp.baseAddress, key.count, ip.baseAddress, dp.baseAddress, input.count, &out, out.count, &moved)
        } } }
        return st == kCCSuccess ? Data(out.prefix(moved)) : nil
    }

    static func encrypt(_ s: inout CipherState, type: UInt8, plaintext: Data, random: (Int) -> Data) throws -> Data {
        let version = Data([3, 3])
        var body = plaintext + mac(s, seq: s.seq, type: type, version: version, payload: plaintext)
        let pad = 16 - (body.count + 1) % 16
        body.append(Data(repeating: UInt8(pad), count: pad + 1))
        let iv = random(16)
        guard let ct = aes(encrypt: true, key: s.key, iv: iv, body) else { throw TLSError.protocolError("encrypt failed") }
        s.seq += 1
        return iv + ct
    }

    static func decrypt(_ s: inout CipherState, type: UInt8, version: Data, _ fragment: Data) throws -> Data {
        let bad = TLSError.protocolError("bad_record_mac")
        guard fragment.count >= 32, fragment.count % 16 == 0 else { throw bad }
        let iv = fragment.prefix(16)
        guard let pt = aes(encrypt: false, key: s.key, iv: Data(iv), Data(fragment.dropFirst(16))), let last = pt.last else { throw bad }
        let padLen = Int(last) + 1
        guard padLen <= pt.count - s.suite.macLen else { throw bad }
        let padStart = pt.count - padLen
        guard pt[padStart...].allSatisfy({ $0 == last }) else { throw bad }
        let content = pt.prefix(padStart - s.suite.macLen)
        let theirMAC = pt[(padStart - s.suite.macLen)..<padStart]
        let ours = mac(s, seq: s.seq, type: type, version: version, payload: Data(content))
        guard Data(theirMAC) == ours else { throw bad }
        s.seq += 1
        return Data(content)
    }

    private func verifyServerFinished(_ body: Data) throws {
        guard expectingServerFinished else { throw TLSError.protocolError("Finished before ChangeCipherSpec") }
        let expected = Self.prf(secret: masterSecret, label: "server finished",
                                seed: Data(SHA256.hash(data: transcript)), length: 12)
        guard body == expected else { throw TLSError.protocolError("server Finished verification failed") }
        isEstablished = true
    }

    // MARK: helpers

    private func handshake(_ type: UInt8, _ body: Data, outbound: Bool) -> Data {
        var m = Data([type, UInt8(body.count >> 16), UInt8((body.count >> 8) & 0xff), UInt8(body.count & 0xff)])
        m.append(body)
        if outbound { transcript.append(m) }
        return m
    }

    private func record(type: UInt8, version: UInt16, _ payload: Data) -> Data {
        var r = Data([type]); r.appendBE16(version); r.appendBE16(UInt16(payload.count)); r.append(payload)
        return r
    }
}
