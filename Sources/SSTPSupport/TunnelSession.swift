import Foundation
import SSTPKit

/// One VPN session for the menu bar app: elevated helper + SSTPConnection + utun pump + reconnect.
/// Callbacks are delivered on the main queue.
public final class TunnelSession {
    public enum State: Equatable {
        case elevating, connecting, authenticating
        case connected(address: String)
        case reconnecting(attempt: Int, inSeconds: Int)
        case stopped(String?)
    }

    public var onState: ((State) -> Void)?
    public var onLog: ((String) -> Void)?
    /// MFA / OTP / push prompts from the EAP layer. Call the completion with the answer, or nil to cancel.
    public var onChallenge: ((String, @escaping (String?) -> Void) -> Void)?

    private let profile: Profile
    private let password: String
    private let helperPath: String?
    private let q = DispatchQueue(label: "sstp.session")
    private var helper: HelperClient?
    private var conn: SSTPConnection?
    private var wasConnected = false
    private var reconnectArmed = false
    private var failedAttempts = 0
    private var stopping = false
    private var retryTimer: DispatchSourceTimer?
    private let utunLock = NSLock()
    private var utun: Utun?

    public static let maxFailedAttempts = 5

    public init(profile: Profile, password: String, helperPath: String?) {
        self.profile = profile; self.password = password; self.helperPath = helperPath
    }

    private func emit(_ s: State) { DispatchQueue.main.async { self.onState?(s) } }
    private func log(_ s: String) { DispatchQueue.main.async { self.onLog?(s) } }

    public func start() {
        q.async { [self] in
            emit(.elevating)
            guard let path = helperPath else { return finish("Helper binary not found (expected sstp-helper in the app bundle)") }
            do {
                helper = try HelperClient.startElevated(helperPath: path, onLog: { [weak self] in self?.log("[helper] \($0)") })
            } catch { return finish("\(error)") }
            if stopping { return finish(nil) }
            connect()
        }
    }

    public func stop() {
        q.async { [self] in
            stopping = true
            retryTimer?.cancel(); retryTimer = nil
            if let c = conn { c.stop() } else { finish(nil) }
        }
    }

    private func connect() {
        emit(.connecting)
        let methods: [PPPAuthMethod] = profile.auth == .eap ? [.eap] : profile.auth == .mschapv2 ? [.mschapv2] : [.eap, .mschapv2]
        let policy: ServerTrustPolicy = profile.pinSHA256.isEmpty ? .system(hostname: nil)
            : .pinned(sha256: Set([Data(hex: profile.pinSHA256) ?? Data()]))
        let ppp = PPPConfig(userName: profile.username, password: password, authMethods: methods, trustPolicy: policy,
                            challengeHandler: { [weak self] prompt, done in
                                DispatchQueue.main.async {
                                    if let h = self?.onChallenge { h(prompt, done) } else { done(nil) }
                                }
                            },
                            notificationHandler: { [weak self] in self?.log("server: \($0)") })
        let cfg = SSTPConfiguration(host: profile.server, port: UInt16(profile.port), ppp: ppp, trustPolicy: policy)
        let c = SSTPConnection(configuration: cfg)
        conn = c
        c.log = { [weak self] msg in self?.log(msg) }
        c.onState = { [weak self] s in self?.q.async { self?.handle(s, from: c) } }
        c.onIPPacket = { [weak self] pkt in
            guard let self else { return }
            self.utunLock.lock(); let u = self.utun; self.utunLock.unlock()
            u?.write(ipv4: TCPClamp.clampMSS(pkt, maxMSS: self.profile.mtu - 40))
        }
        c.start()
    }

    private func handle(_ s: SSTPConnectionState, from c: SSTPConnection) {
        guard c === conn else { return }
        switch s {
        case .idle, .connecting, .negotiating: break
        case .authenticating: emit(.authenticating)
        case .connected(let ip):
            guard let h = helper else { return }
            do {
                let (u, servers) = try h.configureTunnel(ip: ip, serverHost: profile.server, options: profile.netOptions)
                utunLock.lock(); utun = u; utunLock.unlock()
                let mss = profile.mtu - 40
                u.startReading(queue: DispatchQueue(label: "sstp.utun")) { pkt in c.send(ipPacket: TCPClamp.clampMSS(pkt, maxMSS: mss)) }
                wasConnected = true; reconnectArmed = true; failedAttempts = 0
                log("tunnel \(u.name) up: address \(ip.address), peer \(ip.peerAddress), DNS \(servers)")
                emit(.connected(address: ip.address.description))
            } catch {
                log("tunnel setup failed: \(error)")
                stopping = true
                c.stop()
            }
        case .disconnected(let err):
            conn = nil
            utunLock.lock(); let u = utun; utun = nil; utunLock.unlock()
            u?.close()
            _ = try? helper?.send(.reset)
            if stopping { return finish(err) }
            // Reconnect only after an established tunnel dropped, and give up after a few failed retries; a first
            // attempt that never connected (bad password, cert, ...) is reported instead of being retried (MFA pushes!).
            if profile.autoReconnect {
                if wasConnected { wasConnected = false; reconnectArmed = true; failedAttempts = 0 }
                else if reconnectArmed { failedAttempts += 1 }
                if reconnectArmed && failedAttempts < Self.maxFailedAttempts { return scheduleRetry() }
            }
            finish(err ?? "disconnected")
        }
    }

    private func scheduleRetry() {
        let delay = min(60, 2 << min(failedAttempts, 5))  // 2,4,8,...,60s
        emit(.reconnecting(attempt: failedAttempts, inSeconds: delay))
        log("reconnecting in \(delay)s (attempt \(failedAttempts))")
        let t = DispatchSource.makeTimerSource(queue: q)
        t.schedule(deadline: .now() + .seconds(delay))
        t.setEventHandler { [weak self] in self?.retryTimer = nil; if self?.stopping == false { self?.connect() } }
        retryTimer = t
        t.resume()
    }

    private func finish(_ reason: String?) {
        let h = helper; helper = nil
        DispatchQueue.global().async { h?.stop(); DispatchQueue.main.async { self.onState?(.stopped(reason)) } }
    }
}
