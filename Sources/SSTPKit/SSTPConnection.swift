import Foundation

public struct SSTPConfiguration {
    public var host: String
    public var port: UInt16 = 443
    public var ppp: PPPConfig
    /// Validation of the SSTP server's HTTPS certificate.
    public var trustPolicy: ServerTrustPolicy
    /// Diagnostics for interoperability debugging (see `sstp-cli --hash/--hlak`).
    public var hashOverride: UInt8?
    public var hlakVariant: HLAKVariant = .standard

    public init(host: String, port: UInt16 = 443, ppp: PPPConfig, trustPolicy: ServerTrustPolicy = .system(hostname: nil)) {
        self.host = host; self.port = port; self.ppp = ppp; self.trustPolicy = trustPolicy
    }
}

public enum SSTPConnectionState: Equatable {
    case idle, connecting, negotiating, authenticating
    case connected(IPConfig)
    case disconnected(String?)
}

/// A complete SSTP session: TLS -> HTTP -> SSTP -> PPP. All callbacks fire on `queue`.
public final class SSTPConnection {
    public var onState: ((SSTPConnectionState) -> Void)?
    public var onIPPacket: ((Data) -> Void)?
    public var log: ((String) -> Void)?
    public private(set) var state: SSTPConnectionState = .idle

    private let config: SSTPConfiguration
    private let queue: DispatchQueue
    private let transport: SSTPTransport
    private let sstp = SSTPProtocol()
    private let ppp: PPPSession
    private var timer: DispatchSourceTimer?
    private var stopped = false

    public init(configuration: SSTPConfiguration, queue: DispatchQueue = DispatchQueue(label: "sstp.connection")) {
        config = configuration
        self.queue = queue
        transport = SSTPTransport(host: configuration.host, port: configuration.port,
                                  trustPolicy: configuration.trustPolicy, queue: queue)
        ppp = PPPSession(config: configuration.ppp)
        sstp.hashOverride = configuration.hashOverride
        sstp.hlakVariant = configuration.hlakVariant
        sstp.log = { [weak self] in self?.log?($0) }
        ppp.log = { [weak self] in self?.log?($0) }
        wire()
    }

    public func start() {
        queue.async { [self] in
            set(.connecting)
            transport.connect { [weak self] error in
                guard let self else { return }
                if let error { return self.finish(error) }
                self.log?("TLS + HTTP established, server certificate \(self.transport.serverCertificateDER?.count ?? 0) bytes")
                self.set(.negotiating)
                self.sstp.start()
                self.startTimer()
            }
        }
    }

    public func stop() {
        queue.async { [self] in
            guard !stopped else { return }
            if sstp.state == .connected || sstp.state == .negotiating {
                ppp.stop()
                sstp.disconnect()
                // give the disconnect a moment to flush
                queue.asyncAfter(deadline: .now() + 0.3) { [weak self] in self?.finish(nil) }
            } else {
                finish(nil)
            }
        }
    }

    public func send(ipPacket: Data) {
        queue.async { [self] in ppp.sendIP(ipPacket) }
    }

    private func wire() {
        transport.onReceive = { [weak self] in self?.sstp.receive($0) }
        transport.onClosed = { [weak self] in self?.finish($0) }
        sstp.onSend = { [weak self] in self?.transport.send($0) }
        sstp.onClosed = { [weak self] in self?.finish($0) }
        sstp.onPPPFrame = { [weak self] in self?.ppp.receive($0) }
        sstp.onCallAccepted = { [weak self] in
            self?.log?("SSTP call accepted, starting PPP")
            self?.set(.authenticating)
            self?.ppp.start()
        }
        ppp.onSend = { [weak self] in self?.sstp.sendPPP($0) }
        ppp.onAuthenticated = { [weak self] hlak, hadKey in
            guard let self, let cert = self.transport.serverCertificateDER else { return }
            if !hadKey { self.log?("warning: authentication method produced no key material; crypto binding will likely be rejected") }
            self.log?("PPP auth succeeded -> sending CALL_CONNECTED now (before IPCP)")
            do { try self.sstp.sendCallConnected(serverCertificateDER: cert, hlak: hlak) }
            catch { self.finish(error) }
        }
        ppp.onReady = { [weak self] cfg in self?.log?("[ppp] IPCP opened"); self?.set(.connected(cfg)) }
        ppp.onIPPacket = { [weak self] in self?.onIPPacket?($0) }
        ppp.onFailed = { [weak self] in self?.finish(PPPError.failed($0)) }
        ppp.onTerminated = { [weak self] in self?.finish(nil) }
    }

    private func startTimer() {
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 1, repeating: 1)
        t.setEventHandler { [weak self] in self?.sstp.tick(); self?.ppp.tick() }
        t.resume()
        timer = t
    }

    private func set(_ s: SSTPConnectionState) {
        state = s
        onState?(s)
    }

    private func finish(_ error: Error?) {
        guard !stopped else { return }
        stopped = true
        timer?.cancel(); timer = nil
        transport.close()
        set(.disconnected(error.map { "\($0)" }))
    }
}

public enum PPPError: Error, CustomStringConvertible {
    case failed(String)
    public var description: String { if case .failed(let s) = self { return s }; return "" }
}
