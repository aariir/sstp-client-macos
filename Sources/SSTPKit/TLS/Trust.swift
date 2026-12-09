import Foundation
import Security
import CryptoKit

/// How server certificates are validated, for both the SSTP HTTPS connection and the PEAP tunnel.
public enum ServerTrustPolicy {
    /// System trust store, optionally pinning the host name that must match.
    case system(hostname: String?)
    /// Trust only chains containing a certificate with one of these SHA-256 fingerprints (DER).
    case pinned(sha256: Set<Data>)
    /// Evaluate against exactly these DER root/intermediate certificates (enterprise CA).
    case anchors([Data], hostname: String?)
    /// No validation. Development only.
    case insecure
}

public enum TrustEvaluator {
    public static func validate(chain: [Data], policy: ServerTrustPolicy) -> Result<Void, TLSClient.TLSError> {
        func fail(_ s: String) -> Result<Void, TLSClient.TLSError> { .failure(.certificateRejected(s)) }
        switch policy {
        case .insecure:
            return .success(())
        case .pinned(let pins):
            let ok = chain.contains { pins.contains(Data(SHA256.hash(data: $0))) }
            return ok ? .success(()) : fail("no certificate in the chain matches a pinned SHA-256 fingerprint")
        case .system(let host):
            return evaluate(chain: chain, anchors: nil, hostname: host)
        case .anchors(let a, let host):
            return evaluate(chain: chain, anchors: a, hostname: host)
        }
    }

    private static func evaluate(chain: [Data], anchors: [Data]?, hostname: String?) -> Result<Void, TLSClient.TLSError> {
        let certs = chain.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
        guard !certs.isEmpty, certs.count == chain.count else { return .failure(.certificateRejected("unparseable certificate")) }
        var trust: SecTrust?
        let policy = SecPolicyCreateSSL(true, hostname as CFString?)
        guard SecTrustCreateWithCertificates(certs as CFArray, policy, &trust) == errSecSuccess, let trust else {
            return .failure(.certificateRejected("cannot create trust object"))
        }
        if let anchors {
            SecTrustSetAnchorCertificates(trust, anchors.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) } as CFArray)
            SecTrustSetAnchorCertificatesOnly(trust, true)
        }
        var err: CFError?
        if SecTrustEvaluateWithError(trust, &err) { return .success(()) }
        return .failure(.certificateRejected(err.map { CFErrorCopyDescription($0) as String } ?? "evaluation failed"))
    }
}
