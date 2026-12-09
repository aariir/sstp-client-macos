import Foundation

public struct PPPConfig {
    public var userName: String
    public var password: String
    /// Methods we accept from the server, in order of preference.
    public var authMethods: [PPPAuthMethod]
    public var eapContext: EAPContext
    public var eapFactories: [UInt8: EAPMethodFactory]

    public init(userName: String, password: String, authMethods: [PPPAuthMethod] = [.eap, .mschapv2],
                trustPolicy: ServerTrustPolicy = .system(hostname: nil), outerIdentity: String? = nil,
                challengeHandler: @escaping ChallengeHandler = { _, done in done(nil) },
                notificationHandler: @escaping (String) -> Void = { _ in },
                eapFactories: [UInt8: EAPMethodFactory] = EAPClient.defaultFactories()) {
        self.userName = userName
        self.password = password
        self.authMethods = authMethods
        self.eapFactories = eapFactories
        self.eapContext = EAPContext(credentials: EAPCredentials(userName: userName, password: password),
                                     outerIdentity: outerIdentity, trustPolicy: trustPolicy,
                                     challengeHandler: challengeHandler, notificationHandler: notificationHandler)
    }
}

/// PPP client: LCP -> authentication (CHAP/EAP) -> IPCP -> IP packets. Drive from one queue.
public final class PPPSession {
    public var onSend: ((Data) -> Void)?
    /// Authentication finished; `hlak` feeds the SSTP crypto binding. Fires before IPCP starts.
    public var onAuthenticated: ((_ hlak: Data, _ hadKey: Bool) -> Void)?
    public var onReady: ((IPConfig) -> Void)?
    public var onIPPacket: ((Data) -> Void)?
    public var onFailed: ((String) -> Void)?
    public var onTerminated: (() -> Void)?
    /// Secret-free diagnostics; also receives the EAP/PEAP trace.
    public var log: ((String) -> Void)?

    public let lcp: LCP
    public let ipcp = IPCP()
    private let config: PPPConfig
    private var chap: CHAPClient?
    private var eap: EAPClient?
    private var authDone = false
    private var failed = false

    public init(config: PPPConfig) {
        self.config = config
        lcp = LCP(allowed: config.authMethods)
        let userDebug = config.eapContext.debug
        config.eapContext.debug = { [weak self] in userDebug($0); self?.log?("[eap] \($0)") }
        lcp.send = { [weak self] proto, payload in self?.onSend?(PPPFrame.encode(protocol: proto, payload: payload)) }
        ipcp.send = lcp.send
        lcp.onFailed = { [weak self] in self?.fail($0) }
        ipcp.onFailed = { [weak self] in self?.fail($0) }
        lcp.onTerminated = { [weak self] in self?.onTerminated?() }
        lcp.onOpened = { [weak self] in
            self?.log?("[ppp] LCP opened; server-requested authentication: \(self?.lcp.peerAuth.map { "\($0)" } ?? "none")")
            self?.lcpOpened()
        }
        ipcp.onOpened = { [weak self] in
            guard let self else { return }
            self.onReady?(self.ipcp.config)
        }
    }

    public func start() { lcp.open() }
    public func stop() { lcp.close() }

    public func tick() {
        lcp.tick()
        ipcp.tick()
    }

    public func sendIP(_ packet: Data) {
        guard ipcp.state == .opened, let first = packet.first else { return }
        let proto = (first >> 4) == 6 ? PPPProtocol.ipv6 : PPPProtocol.ipv4
        onSend?(PPPFrame.encode(protocol: proto, payload: packet))
    }

    public func receive(_ frame: Data) {
        guard let (proto, payload) = PPPFrame.decode(frame) else { return }
        switch proto {
        case PPPProtocol.lcp: lcp.receive(payload)
        case PPPProtocol.chap: handleChap(payload)
        case PPPProtocol.eap: handleEAP(payload)
        case PPPProtocol.ipcp: if authDone { ipcp.receive(payload) }
        case PPPProtocol.ipv4, PPPProtocol.ipv6: if ipcp.state == .opened { onIPPacket?(payload) }
        default:
            if lcp.state == .opened { lcp.sendProtocolReject(proto: proto, packet: payload) }
        }
    }

    private func lcpOpened() {
        guard lcp.peerAuth == nil else { return }
        authFinished(hlak: Data(repeating: 0, count: 32), hadKey: false)
    }

    private func handleChap(_ payload: Data) {
        guard lcp.peerAuth == .mschapv2 else { return }
        if chap == nil {
            let c = CHAPClient(userName: config.userName, password: config.password)
            c.send = { [weak self] in self?.onSend?(PPPFrame.encode(protocol: PPPProtocol.chap, payload: $0)) }
            c.onResult = { [weak self] r in
                switch r {
                case .success(let hlak): self?.authFinished(hlak: hlak, hadKey: true)
                case .failure(let m): self?.fail(m)
                }
            }
            chap = c
        }
        chap?.receive(payload)
    }

    private func handleEAP(_ payload: Data) {
        guard lcp.peerAuth == .eap else { return }
        if eap == nil {
            let c = EAPClient(context: config.eapContext, factories: config.eapFactories)
            c.send = { [weak self] in self?.onSend?(PPPFrame.encode(protocol: PPPProtocol.eap, payload: $0)) }
            c.onResult = { [weak self] r in
                switch r {
                case .success(let hlak, let hadKey): self?.authFinished(hlak: hlak, hadKey: hadKey)
                case .failure(let m): self?.fail(m)
                }
            }
            eap = c
        }
        eap?.receive(payload)
    }

    private func authFinished(hlak: Data, hadKey: Bool) {
        guard !authDone else { return }
        authDone = true
        log?("[ppp] authentication finished (key material: \(hadKey), HLAK fingerprint \(EAPClient.fingerprint(hlak))); IPCP not yet started")
        onAuthenticated?(hlak, hadKey)
        ipcp.open()
    }

    private func fail(_ message: String) {
        guard !failed else { return }
        failed = true
        onFailed?(message)
    }
}
