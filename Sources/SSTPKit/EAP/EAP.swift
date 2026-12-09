import Foundation
import CryptoKit

public enum EAPCode { public static let request: UInt8 = 1, response: UInt8 = 2, success: UInt8 = 3, failure: UInt8 = 4 }
public enum EAPType {
    public static let identity: UInt8 = 1, notification: UInt8 = 2, nak: UInt8 = 3, gtc: UInt8 = 6
    public static let tls: UInt8 = 13, peap: UInt8 = 25, mschapv2: UInt8 = 26, extensions: UInt8 = 33
}

/// Asks the user for a response to a server challenge (OTP / push approval / PIN ...).
/// Call `completion(nil)` to abort authentication. May be invoked on any queue, once.
public typealias ChallengeHandler = (_ prompt: String, _ completion: @escaping (String?) -> Void) -> Void

public struct EAPCredentials {
    public var userName: String
    public var password: String
    public init(userName: String, password: String) { self.userName = userName; self.password = password }
}

public final class EAPContext {
    public var credentials: EAPCredentials
    /// Identity sent in the outer EAP-Response/Identity (e.g. an anonymous name for PEAP). Defaults to the user name.
    public var outerIdentity: String?
    public var challengeHandler: ChallengeHandler
    public var notificationHandler: (String) -> Void
    public var trustPolicy: ServerTrustPolicy
    public var random: (Int) -> Data
    /// Secret-free diagnostics sink.
    public var debug: (String) -> Void = { _ in }
    /// Answer a PEAP cryptobinding TLV request (MS-PEAP) when the server sends one.
    public var peapCryptobinding = true
    /// Receives NSS key-log lines for the PEAP TLS tunnel (contains the master secret; opt-in diagnostics only).
    public var tlsKeyLog: ((String) -> Void)?
    /// Diagnostics: use InnerMPPERecvKey | InnerMPPESendKey as the PEAP ISK instead of Send | Recv.
    public var peapISKSwapped = false

    public init(credentials: EAPCredentials, outerIdentity: String? = nil,
                trustPolicy: ServerTrustPolicy = .system(hostname: nil),
                challengeHandler: @escaping ChallengeHandler = { _, done in done(nil) },
                notificationHandler: @escaping (String) -> Void = { _ in },
                random: @escaping (Int) -> Data = secureRandom) {
        self.credentials = credentials
        self.outerIdentity = outerIdentity
        self.trustPolicy = trustPolicy
        self.challengeHandler = challengeHandler
        self.notificationHandler = notificationHandler
        self.random = random
    }
}

public enum EAPMethodResult {
    /// Response body (everything after the type octet).
    case response(Data)
    case noResponse
    case failure(String)
}

/// Plug-in point for authentication methods. Register extra ones via `EAPClient.methodFactories`.
public protocol EAPMethod: AnyObject {
    var type: UInt8 { get }
    /// Master Session Key once the method completed (needed for the SSTP crypto binding).
    var msk: Data? { get }
    func process(request body: Data, id: UInt8, completion: @escaping (EAPMethodResult) -> Void)
}

public typealias EAPMethodFactory = (EAPContext) -> EAPMethod

/// Handles Identity / Notification / Nak and routes the rest to method instances.
public final class EAPDispatcher {
    public var factories: [UInt8: EAPMethodFactory]
    /// Order in which we advertise methods in a Nak.
    public var preference: [UInt8]
    public let context: EAPContext
    private let identity: () -> String
    private var active: [UInt8: EAPMethod] = [:]
    public private(set) var lastMethod: EAPMethod?

    public init(context: EAPContext, factories: [UInt8: EAPMethodFactory], preference: [UInt8], identity: @escaping () -> String) {
        self.context = context; self.factories = factories; self.preference = preference; self.identity = identity
    }

    /// `completion` receives the response type and body.
    public func handle(type: UInt8, body: Data, id: UInt8, completion: @escaping (UInt8, EAPMethodResult) -> Void) {
        switch type {
        case EAPType.identity:
            completion(EAPType.identity, .response(Data(identity().utf8)))
        case EAPType.notification:
            context.notificationHandler(String(decoding: body, as: UTF8.self))
            completion(EAPType.notification, .response(Data()))
        default:
            if active[type] == nil, let f = factories[type] { active[type] = f(context) }
            guard let m = active[type] else {
                let list = preference.filter { factories[$0] != nil }
                completion(EAPType.nak, .response(list.isEmpty ? Data([0]) : Data(list)))
                return
            }
            lastMethod = m
            m.process(request: body, id: id) { completion(type, $0) }
        }
    }
}

public final class EAPClient {
    public enum Result { case success(hlak: Data, hadKey: Bool), failure(String) }

    public var send: ((Data) -> Void)?
    public var onResult: ((Result) -> Void)?
    public let dispatcher: EAPDispatcher
    private let context: EAPContext
    private var lastID: Int = -1
    private var lastResponse: Data?
    private var finished = false

    public static func defaultFactories() -> [UInt8: EAPMethodFactory] {
        [EAPType.mschapv2: { EAPMSCHAPv2Method(context: $0) },
         EAPType.gtc: { EAPGTCMethod(context: $0) },
         EAPType.peap: { PEAPMethod(context: $0) }]
    }

    public init(context: EAPContext, factories: [UInt8: EAPMethodFactory] = EAPClient.defaultFactories()) {
        self.context = context
        dispatcher = EAPDispatcher(context: context, factories: factories,
                                   preference: [EAPType.peap, EAPType.mschapv2, EAPType.gtc],
                                   identity: { context.outerIdentity ?? context.credentials.userName })
    }

    public func receive(_ payload: Data) {
        guard !finished, let p = PPPControlPacket.parse(payload) else { return }
        context.debug("EAP <- \(Self.codeName(p.code)) id=\(p.id)\(p.data.first.map { " type=\($0) (\(Self.typeName($0)))" } ?? "")")
        switch p.code {
        case EAPCode.request: handleRequest(p)
        case EAPCode.success:
            finished = true
            let peap = dispatcher.lastMethod as? PEAPMethod
            context.debug("EAP-Success; last method \(dispatcher.lastMethod.map { "type \($0.type)" } ?? "none"); key source: \(peap?.mskSource ?? (dispatcher.lastMethod?.msk != nil ? "eap-mschapv2" : "none")); MSK fingerprint \(dispatcher.lastMethod?.msk.map { Self.fingerprint($0) } ?? "-")")
            if let msk = dispatcher.lastMethod?.msk {
                onResult?(.success(hlak: msk, hadKey: true))
            } else {
                onResult?(.success(hlak: Data(repeating: 0, count: 32), hadKey: false))
            }
        case EAPCode.failure:
            finished = true
            onResult?(.failure((dispatcher.lastMethod as? PEAPMethod)?.failureReason ?? "EAP-Failure from server"))
        default: break
        }
    }

    static func codeName(_ c: UInt8) -> String {
        switch c { case 1: return "Request"; case 2: return "Response"; case 3: return "Success"; case 4: return "Failure"; default: return "code\(c)" }
    }

    static func typeName(_ t: UInt8) -> String {
        switch t { case 1: return "Identity"; case 2: return "Notification"; case 3: return "Nak"; case 6: return "GTC"
        case 13: return "TLS"; case 25: return "PEAP"; case 26: return "MSCHAPv2"; case 33: return "Extensions/TLV"; default: return "?" }
    }

    /// First 4 bytes of SHA256 over the first 32 key bytes: enough to compare runs, useless as a secret.
    static func fingerprint(_ key: Data) -> String { UnsafeDiagnostics.sensitive(Data(SHA256.hash(data: key.prefix(32))).prefix(4).hex) }

    private func handleRequest(_ p: PPPControlPacket) {
        guard let type = p.data.first else { return }
        if Int(p.id) == lastID, let r = lastResponse { send?(r); return }
        lastID = Int(p.id)
        lastResponse = nil
        dispatcher.handle(type: type, body: Data(p.data.dropFirst()), id: p.id) { [weak self] rtype, result in
            guard let self, !self.finished else { return }
            switch result {
            case .response(let body):
                let pkt = PPPControlPacket(code: EAPCode.response, id: p.id, data: Data([rtype]) + body).encode()
                self.context.debug("EAP -> Response id=\(p.id) type=\(rtype) (\(Self.typeName(rtype))), \(body.count) bytes")
                self.lastResponse = pkt
                self.send?(pkt)
            case .noResponse: break
            case .failure(let m):
                self.finished = true
                self.onResult?(.failure(m))
            }
        }
    }
}
