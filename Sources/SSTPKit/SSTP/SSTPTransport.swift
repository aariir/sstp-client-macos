import Foundation
import Network
import Security

/// HTTPS + SSTP_DUPLEX_POST byte stream over Network.framework.
public final class SSTPTransport {
    public enum TransportError: Error, CustomStringConvertible {
        case http(String)
        case closed
        public var description: String {
            switch self {
            case .http(let s): return "SSTP HTTP handshake failed: \(s)"
            case .closed: return "connection closed by server"
            }
        }
    }

    public var onReceive: ((Data) -> Void)?
    public var onClosed: ((Error?) -> Void)?
    public private(set) var serverCertificateDER: Data?
    public private(set) var certificateChainDER: [Data] = []

    private let host: String
    private let port: UInt16
    private let policy: ServerTrustPolicy
    private let queue: DispatchQueue
    private var connection: NWConnection?
    private var finished = false
    private var httpBuffer = Data()
    private var established: ((Error?) -> Void)?
    private var trustFailure: String?

    public init(host: String, port: UInt16 = 443, trustPolicy: ServerTrustPolicy, queue: DispatchQueue) {
        self.host = host; self.port = port; self.queue = queue
        switch trustPolicy {
        case .system(nil): policy = .system(hostname: host)
        case .anchors(let a, nil): policy = .anchors(a, hostname: host)
        default: policy = trustPolicy
        }
    }

    public static let sstpURI = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/"

    /// Connects, performs TLS and the SSTP HTTP upgrade; `completion` fires once.
    public func connect(completion: @escaping (Error?) -> Void) {
        established = completion
        let tls = NWProtocolTLS.Options()
        let sec = tls.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(sec, .TLSv12)
        sec_protocol_options_set_tls_server_name(sec, host)
        let policy = self.policy
        sec_protocol_options_set_verify_block(sec, { [weak self] _, trust, complete in
            let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
            let certs = (SecTrustCopyCertificateChain(secTrust) as? [SecCertificate]) ?? []
            let der = certs.map { SecCertificateCopyData($0) as Data }
            self?.queue.async {
                self?.certificateChainDER = der
                self?.serverCertificateDER = der.first
            }
            switch TrustEvaluator.validate(chain: der, policy: policy) {
            case .success: complete(true)
            case .failure(let e): self?.queue.async { self?.trustFailure = "\(e)" }; complete(false)
            }
        }, queue)

        let params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        let c = NWConnection(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port)!, using: params)
        connection = c
        c.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready: self.sendHTTPRequest()
            case .failed(let e): self.fail(self.trustFailure.map { TLSClient.TLSError.certificateRejected($0) } ?? e)
            case .waiting(let e): self.fail(self.trustFailure.map { TLSClient.TLSError.certificateRejected($0) } ?? e)
            case .cancelled: self.fail(TransportError.closed)
            default: break
            }
        }
        c.start(queue: queue)
    }

    public func send(_ data: Data) {
        connection?.send(content: data, completion: .contentProcessed { [weak self] e in
            if let e { self?.fail(e) }
        })
    }

    public func close() {
        finished = true
        connection?.cancel()
        connection = nil
    }

    private func sendHTTPRequest() {
        let req = "SSTP_DUPLEX_POST \(Self.sstpURI) HTTP/1.1\r\n" +
            "SSTPCORRELATIONID: {\(UUID().uuidString)}\r\n" +
            "Content-Length: 18446744073709551615\r\n" +
            "Host: \(host)\r\n\r\n"
        send(Data(req.utf8))
        receiveLoop()
    }

    private func receiveLoop() {
        connection?.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self, !self.finished else { return }
            if let data, !data.isEmpty { self.handle(data) }
            if let error { return self.fail(error) }
            if isComplete { return self.fail(TransportError.closed) }
            self.receiveLoop()
        }
    }

    private func handle(_ data: Data) {
        guard let established else { onReceive?(data); return }
        httpBuffer.append(data)
        guard let range = httpBuffer.range(of: Data("\r\n\r\n".utf8)) else {
            if httpBuffer.count > 8192 { fail(TransportError.http("oversized response")) }
            return
        }
        let head = String(decoding: httpBuffer[..<range.lowerBound], as: UTF8.self)
        let rest = Data(httpBuffer[range.upperBound...])
        httpBuffer = Data()
        self.established = nil
        let status = head.split(separator: "\r\n").first.map(String.init) ?? head
        guard status.contains(" 200") else {
            established(TransportError.http(status))
            return fail(TransportError.http(status), notify: false)
        }
        established(nil)
        if !rest.isEmpty { onReceive?(rest) }
    }

    private func fail(_ error: Error, notify: Bool = true) {
        guard !finished else { return }
        finished = true
        connection?.cancel()
        if let e = established { established = nil; e(error); return }
        if notify { onClosed?(error) }
    }
}
