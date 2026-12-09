import Foundation

/// Transport-independent SSTP control state machine. Feed it bytes read from the HTTPS stream and
/// it emits bytes to write via `onSend`. Not thread-safe: drive from a single queue.
public final class SSTPProtocol {
    public enum State: Equatable { case idle, connectRequested, negotiating, connected, disconnecting, closed }

    public private(set) var state: State = .idle
    public private(set) var serverNonce: Data?
    public private(set) var hashProtocol: UInt8?

    public var onSend: ((Data) -> Void)?
    public var onPPPFrame: ((Data) -> Void)?
    /// Called once the server accepted the call; PPP negotiation may begin.
    public var onCallAccepted: (() -> Void)?
    public var onClosed: ((Error?) -> Void)?
    /// Secret-free diagnostics (message dumps without key material).
    public var log: ((String) -> Void)?
    /// Diagnostics: force a hash protocol (1 = SHA1, 2 = SHA256) instead of the strongest offered.
    public var hashOverride: UInt8?
    public var hlakVariant: HLAKVariant = .standard

    public static let echoIdleInterval = 60
    public static let echoTimeout = 180
    private var idleSeconds = 0
    private var silentSeconds = 0
    private var echoOutstanding = false
    private var parser = SSTPFrameParser()

    public init() {}

    public func start() {
        guard state == .idle else { return }
        state = .connectRequested
        send(SSTPControlMessage(type: SSTPMessageType.callConnectRequest.rawValue,
                                attributes: [SSTPAttribute(id: SSTPAttributeID.encapsulatedProtocolID.rawValue,
                                                           value: Data([0x00, 0x01]))]))
    }

    public func sendPPP(_ frame: Data) {
        guard state == .negotiating || state == .connected else { return }
        idleSeconds = 0
        onSend?(SSTPCodec.encodeData(frame))
    }

    /// Completes the call after PPP authentication and IPCP. `hlak` comes from the auth layer.
    public func sendCallConnected(serverCertificateDER: Data, hlak: Data) throws {
        guard state == .negotiating, let nonce = serverNonce, let hp = hashProtocol else {
            throw SSTPError.malformed("CALL_CONNECTED in state \(state)")
        }
        let pkt = CryptoBinding.buildCallConnected(nonce: nonce, serverCertificateDER: serverCertificateDER,
                                                   hashProtocol: hp, hlak: hlakVariant.apply(hlak))
        log?("sending CALL_CONNECTED (\(pkt.count) bytes, hash protocol \(hp), HLAK input \(hlak.count) bytes, variant \(hlakVariant.rawValue)): \(UnsafeDiagnostics.sensitive(pkt.prefix(80).hex)) mac=\(UnsafeDiagnostics.sensitive(pkt.suffix(32).hex))")
        log?("  server certificate \(serverCertificateDER.count) bytes, sha1=\(CryptoBinding.sha1Hex(serverCertificateDER)) sha256=\(CryptoBinding.sha256Hex(serverCertificateDER))")
        onSend?(pkt)
        state = .connected
    }

    public func disconnect() {
        guard state != .closed, state != .disconnecting else { return }
        state = .disconnecting
        send(SSTPControlMessage(type: SSTPMessageType.callDisconnect.rawValue,
                                attributes: [SSTPAttribute(id: SSTPAttributeID.statusInfo.rawValue,
                                                           value: Data([0, 0, 0, 0, 0, 0, 0, 0, 0]))]))
    }

    public func receive(_ bytes: Data) {
        silentSeconds = 0
        echoOutstanding = false
        do {
            for f in try parser.feed(bytes) {
                switch f {
                case .data(let d): onPPPFrame?(d)
                case .control(let c): handle(c)
                }
            }
        } catch {
            close(error)
        }
    }

    /// Call once per second.
    public func tick() {
        guard state == .negotiating || state == .connected else { return }
        idleSeconds += 1
        silentSeconds += 1
        if silentSeconds >= Self.echoTimeout {
            close(SSTPProtocolError.keepaliveTimeout)
        } else if idleSeconds >= Self.echoIdleInterval {
            idleSeconds = 0
            send(SSTPControlMessage(type: SSTPMessageType.echoRequest.rawValue))
        }
    }

    private func handle(_ m: SSTPControlMessage) {
        guard let t = m.messageType else { return }
        switch t {
        case .callConnectAck:
            guard state == .connectRequested, let cbr = m.attribute(.cryptoBindingRequest), cbr.count >= 36 else {
                return close(SSTPProtocolError.unexpected("bad CALL_CONNECT_ACK"))
            }
            let offered = cbr[cbr.startIndex + 3]
            hashProtocol = CryptoBinding.chooseHash(serverBitmask: offered)
            if let o = hashOverride, offered & o != 0 { hashProtocol = o }
            log?("CALL_CONNECT_ACK: \(UnsafeDiagnostics.sensitive(m.encode().hex))")
            log?("  crypto binding request: \(cbr.count) bytes, hash bitmask offered 0x\(String(offered, radix: 16)), chosen \(hashProtocol.map { String($0) } ?? "none"), nonce \(UnsafeDiagnostics.sensitive(cbr.dropFirst(4).prefix(32).hex))")
            guard hashProtocol != nil else { return close(SSTPProtocolError.unexpected("no common hash protocol")) }
            serverNonce = Data(cbr[(cbr.startIndex + 4)..<(cbr.startIndex + 36)])
            state = .negotiating
            onCallAccepted?()
        case .callConnectNak, .callAbort:
            log?("received \(t): \(UnsafeDiagnostics.sensitive(m.encode().hex))")
            close(SSTPProtocolError.rejected(Self.statusText(m)))
        case .callDisconnect:
            send(SSTPControlMessage(type: SSTPMessageType.callDisconnectAck.rawValue))
            close(nil)
        case .callDisconnectAck:
            close(nil)
        case .echoRequest:
            send(SSTPControlMessage(type: SSTPMessageType.echoResponse.rawValue))
        case .echoResponse, .callConnectRequest, .callConnected:
            break
        }
    }

    private func send(_ m: SSTPControlMessage) { onSend?(m.encode()) }

    private func close(_ error: Error?) {
        guard state != .closed else { return }
        state = .closed
        onClosed?(error)
    }

    static func statusText(_ m: SSTPControlMessage) -> String {
        guard let s = m.attribute(.statusInfo), s.count >= 8 else { return "no status" }
        let attrID = s[s.startIndex + 3], status = s.be32(at: 4)
        return "attribute \(attrID) status 0x\(String(status, radix: 16))"
    }
}

public enum SSTPProtocolError: Error, CustomStringConvertible {
    case unexpected(String)
    case rejected(String)
    case keepaliveTimeout
    public var description: String {
        switch self {
        case .unexpected(let s): return s
        case .rejected(let s): return "server rejected the call (\(s))"
        case .keepaliveTimeout: return "SSTP keepalive timeout"
        }
    }
}
