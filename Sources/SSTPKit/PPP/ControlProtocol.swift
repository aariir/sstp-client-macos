import Foundation

/// Option negotiation automaton of RFC 1661 section 4, shared by LCP and IPCP.
/// Single-threaded; `tick()` must be called once per second to drive retransmission.
open class ControlProtocol {
    public enum State { case closed, reqSent, ackRcvd, ackSent, opened }
    public enum Verdict { case ack, nak([PPPOption]), reject([PPPOption]) }

    public enum Code {
        public static let configRequest: UInt8 = 1, configAck: UInt8 = 2, configNak: UInt8 = 3, configReject: UInt8 = 4
        public static let terminateRequest: UInt8 = 5, terminateAck: UInt8 = 6, codeReject: UInt8 = 7
    }

    public private(set) var state: State = .closed
    public let protocolNumber: UInt16
    /// Sends a PPP payload (without the protocol field) for `protocolNumber`.
    public var send: ((UInt16, Data) -> Void)?
    public var onOpened: (() -> Void)?
    public var onFailed: ((String) -> Void)?
    public var onTerminated: (() -> Void)?

    public var maxConfigureRetries = 10
    public var retransmitSeconds = 3
    private var nextID: UInt8 = 0
    private var lastRequestID: UInt8 = 0
    private var lastRequest: [PPPOption] = []
    private var retries = 0
    private var countdown = 0

    public init(protocolNumber: UInt16) { self.protocolNumber = protocolNumber }

    // MARK: override points
    open func buildRequest() -> [PPPOption] { [] }
    open func evaluate(peerRequest: [PPPOption]) -> Verdict { .ack }
    open func peerAcked(_ options: [PPPOption]) {}
    open func peerNaked(_ options: [PPPOption]) {}
    open func peerRejected(_ options: [PPPOption]) {}
    open func handleOther(_ packet: PPPControlPacket) -> Bool { false }
    open func peerRequestAccepted(_ options: [PPPOption]) {}

    // MARK: control
    public func open() {
        guard state == .closed else { return }
        sendRequest()
        state = .reqSent
    }

    public func close() {
        guard state != .closed else { return }
        emit(PPPControlPacket(code: Code.terminateRequest, id: bumpID()))
        state = .closed
    }

    public func tick() {
        guard state == .reqSent || state == .ackRcvd || state == .ackSent else { return }
        countdown -= 1
        if countdown > 0 { return }
        if retries >= maxConfigureRetries {
            state = .closed
            onFailed?("no response to Configure-Request (protocol 0x\(String(protocolNumber, radix: 16)))")
            return
        }
        sendRequest()
        if state == .ackRcvd { state = .reqSent }
    }

    public func receive(_ payload: Data) {
        guard let p = PPPControlPacket.parse(payload), state != .closed else { return }
        switch p.code {
        case Code.configRequest: handleRequest(p)
        case Code.configAck: handleAck(p)
        case Code.configNak, Code.configReject: handleNakReject(p)
        case Code.terminateRequest:
            emit(PPPControlPacket(code: Code.terminateAck, id: p.id))
            state = .closed
            onTerminated?()
        case Code.terminateAck:
            if state == .opened { sendRequest(); state = .reqSent }
        default:
            if !handleOther(p) {
                var d = Data(); d.append(p.encode().prefix(1400))
                emit(PPPControlPacket(code: Code.codeReject, id: bumpID(), data: d))
            }
        }
    }

    public func emit(_ p: PPPControlPacket) { send?(protocolNumber, p.encode()) }

    public func bumpID() -> UInt8 { nextID &+= 1; return nextID }

    private func sendRequest() {
        lastRequest = buildRequest()
        lastRequestID = bumpID()
        retries += 1
        countdown = retransmitSeconds
        emit(PPPControlPacket(code: Code.configRequest, id: lastRequestID, data: PPPOption.encode(lastRequest)))
    }

    private func becomeOpen() {
        retries = 0
        state = .opened
        onOpened?()
    }

    private func handleRequest(_ p: PPPControlPacket) {
        guard let opts = PPPOption.parse(p.data) else { return }
        switch evaluate(peerRequest: opts) {
        case .ack:
            emit(PPPControlPacket(code: Code.configAck, id: p.id, data: p.data))
            peerRequestAccepted(opts)
            switch state {
            case .reqSent: state = .ackSent
            case .ackRcvd: becomeOpen()
            case .opened: sendRequest(); state = .ackSent
            default: break
            }
        case .nak(let o):
            emit(PPPControlPacket(code: Code.configNak, id: p.id, data: PPPOption.encode(o)))
            if state == .ackSent { state = .reqSent } else if state == .opened { sendRequest(); state = .reqSent }
        case .reject(let o):
            emit(PPPControlPacket(code: Code.configReject, id: p.id, data: PPPOption.encode(o)))
            if state == .ackSent { state = .reqSent } else if state == .opened { sendRequest(); state = .reqSent }
        }
    }

    private func handleAck(_ p: PPPControlPacket) {
        guard p.id == lastRequestID else { return }
        peerAcked(lastRequest)
        switch state {
        case .reqSent: state = .ackRcvd
        case .ackSent: becomeOpen()
        case .ackRcvd, .opened: sendRequest(); state = .reqSent
        case .closed: break
        }
    }

    private func handleNakReject(_ p: PPPControlPacket) {
        guard p.id == lastRequestID, let opts = PPPOption.parse(p.data) else { return }
        if p.code == Code.configNak { peerNaked(opts) } else { peerRejected(opts) }
        sendRequest()
        if state == .ackRcvd || state == .opened { state = .reqSent }
    }
}
