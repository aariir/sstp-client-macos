import Foundation

/// PEAPv0 (EAP type 25) with Microsoft-style inner EAP (MSCHAPv2, GTC) and Result TLVs.
/// Not implemented: cryptobinding TLV, fast reconnect, PEAPv1.
public final class PEAPMethod: EAPMethod {
    public let type = EAPType.peap
    public private(set) var msk: Data?
    /// Where `msk` came from: "tls-prf" (no cryptobinding) or "peap-csk" (cryptobinding).
    public private(set) var mskSource = "none"
    public static let maxFragment = 1000

    private enum Flag { static let length: UInt8 = 0x80, more: UInt8 = 0x40, start: UInt8 = 0x20 }

    private let context: EAPContext
    private var tls: TLSClient?
    private var inner: EAPDispatcher!
    private var incoming = Data()
    private var outgoing = Data()
    private var fragmentTotal = 0
    private var fragmentsSent = 0
    private var innerAuthOK = false
    private var startOuterTLV = Data()
    var tlsKeyMaterial: Data?

    public init(context: EAPContext) {
        self.context = context
        inner = EAPDispatcher(
            context: context,
            factories: [EAPType.mschapv2: { EAPMSCHAPv2Method(context: $0) }, EAPType.gtc: { EAPGTCMethod(context: $0) }],
            preference: [EAPType.mschapv2, EAPType.gtc],
            identity: { context.credentials.userName })
    }

    public func process(request body: Data, id: UInt8, completion: @escaping (EAPMethodResult) -> Void) {
        guard let flags = body.first else { return completion(.failure("empty PEAP packet")) }
        var payload = Data(body.dropFirst())

        if flags & Flag.start != 0 {
            startOuterTLV = payload
            context.debug("PEAP Start: version \(flags & 7), outer TLV bytes \(payload.count)")
            let c = TLSClient(random: context.random)
            let policy = context.trustPolicy
            c.certificateValidator = { TrustEvaluator.validate(chain: $0, policy: policy) }
            tls = c
            outgoing = c.start()
            return sendFragment(completion)
        }
        guard let tls else { return completion(.failure("PEAP data before Start")) }
        if flags & Flag.length != 0 {
            guard payload.count >= 4 else { return completion(.failure("short PEAP length field")) }
            payload = Data(payload.dropFirst(4))
        }
        if payload.isEmpty && incoming.isEmpty && flags & Flag.more == 0 {
            // Server acknowledging our fragment.
            return outgoing.isEmpty ? completion(.response(Data([0]))) : sendFragment(completion)
        }
        incoming.append(payload)
        if flags & Flag.more != 0 { return completion(.response(Data([0]))) }

        let message = incoming
        incoming = Data()
        do {
            let r = try tls.receive(message)
            outgoing.append(r.out)
            if tls.isEstablished, msk == nil {
                msk = tls.exportKeyingMaterial(label: "client EAP encryption", length: 64)
                tlsKeyMaterial = msk
                mskSource = "tls-prf"
                let suite = tls.negotiatedSuiteID.map { String(format: "0x%04X", $0) } ?? "?"
                context.debug("PEAP TLS established: TLS 1.2, suite \(suite), server session id length \(tls.serverSessionIDLength) (we offer none, so no resumption); tunnel key fingerprint \(EAPClient.fingerprint(msk ?? Data()))")
                context.tlsKeyLog?(tls.keyLogLine)
            }
            if r.appData.isEmpty { return flush(completion) }
            handleInner(r.appData, outerID: id) { [weak self] reply in
                guard let self else { return }
                do {
                    if let reply { self.outgoing.append(try tls.encrypt(applicationData: reply)) }
                    self.flush(completion)
                } catch { completion(.failure("\(error)")) }
            }
        } catch {
            completion(.failure("PEAP TLS: \(error)"))
        }
    }

    private func flush(_ completion: @escaping (EAPMethodResult) -> Void) {
        outgoing.isEmpty ? completion(.response(Data([0]))) : sendFragment(completion)
    }

    private func sendFragment(_ completion: (EAPMethodResult) -> Void) {
        if fragmentTotal == 0 { fragmentTotal = outgoing.count; fragmentsSent = 0 }
        let chunk = outgoing.prefix(Self.maxFragment)
        outgoing = Data(outgoing.dropFirst(chunk.count))
        let more = !outgoing.isEmpty
        var flags: UInt8 = 0
        var out = Data()
        if fragmentsSent == 0 && fragmentTotal > Self.maxFragment { flags |= Flag.length }
        if more { flags |= Flag.more }
        out.append(flags)
        if flags & Flag.length != 0 { out.appendBE32(UInt32(fragmentTotal)) }
        out.append(chunk)
        fragmentsSent += 1
        if !more { fragmentTotal = 0 }
        completion(.response(out))
    }

    // MARK: tunnelled EAP

    /// Inner packets may arrive with or without the EAP Code/Id/Length header (Microsoft omits it).
    static func normalizeInner(_ d: Data, outerID: UInt8) -> (code: UInt8, id: UInt8, body: Data)? {
        guard let first = d.first else { return nil }
        if d.count >= 4, (1...4).contains(first), Int(d.be16(at: 2)) == d.count {
            return (first, d[d.startIndex + 1], Data(d.dropFirst(4)))
        }
        return (EAPCode.request, outerID, d)
    }

    func handleInner(_ data: Data, outerID: UInt8, reply: @escaping (Data?) -> Void) {
        guard let pkt = Self.normalizeInner(data, outerID: outerID) else { return reply(nil) }
        switch pkt.code {
        case EAPCode.success: context.debug("PEAP inner EAP-Success"); innerAuthOK = true; return reply(nil)
        case EAPCode.failure: context.debug("PEAP inner EAP-Failure"); return reply(nil)
        default: break
        }
        context.debug("PEAP inner EAP \(EAPClient.codeName(pkt.code)) id=\(pkt.id)\(pkt.body.first.map { " type=\($0) (\(EAPClient.typeName($0)))" } ?? "")")
        guard let type = pkt.body.first else { return reply(nil) }
        let body = Data(pkt.body.dropFirst())
        func wrap(_ t: UInt8, _ b: Data) -> Data {
            PPPControlPacket(code: EAPCode.response, id: pkt.id, data: Data([t]) + b).encode()
        }
        if type == EAPType.extensions {
            return reply(wrap(type, resultTLVResponse(for: body)))
        }
        inner.handle(type: type, body: body, id: pkt.id) { [weak self] rtype, result in
            switch result {
            case .response(let b):
                if let m = self?.inner.lastMethod as? EAPMSCHAPv2Method, m.succeeded { self?.innerAuthOK = true }
                reply(wrap(rtype, b))
            case .noResponse: reply(nil)
            case .failure(let m): self?.fail(m); reply(nil)
            }
        }
    }

    /// Answers the PEAPv0 Result TLV (and ignores the rest).
    private func resultTLVResponse(for body: Data) -> Data {
        context.debug("PEAP Result/TLV request (Cryptobinding present: \(PEAPCryptobinding.parseRequest(in: body) != nil)), types \(PEAPCryptobinding.tlvTypes(in: body)): \(UnsafeDiagnostics.sensitive(body.hex))")
        var extra = Data()
        if context.peapCryptobinding, let req = PEAPCryptobinding.parseRequest(in: body), let tk = tlsKeyMaterial {
            extra = answerCryptobinding(req, tunnelKey: tk)
        }
        var i = body.startIndex
        while i + 4 <= body.endIndex {
            let t = body.be16(at: i - body.startIndex), l = Int(body.be16(at: i - body.startIndex + 2))
            if t & 0x3fff == 3 {
                var r = Data(); r.appendBE16(0x8003); r.appendBE16(2); r.appendBE16(innerAuthOK ? 1 : 2)
                return r + extra
            }
            i += 4 + l
        }
        return Data()
    }

    /// Validates the server's cryptobinding request, returns our response TLV and switches the MSK to the CSK.
    private func answerCryptobinding(_ req: PEAPCryptobinding.Request, tunnelKey: Data) -> Data {
        let innerKeys = (self.inner.lastMethod as? EAPMSCHAPv2Method)?.sessionKeys
        let isk = PEAPCryptobinding.isk(inner: innerKeys, swapped: context.peapISKSwapped)
        let (ipmk, cmk) = PEAPCryptobinding.deriveIPMKAndCMK(tunnelKey: tunnelKey, isk: isk)
        let zero = Data(repeating: 0, count: 20)
        let want = PEAPCryptobinding.compoundMAC(
            cmk: cmk, tlvWithZeroMAC: PEAPCryptobinding.tlv(subType: 0, nonce: req.nonce, mac: zero), outerTLVData: Data())
        let valid = want == req.mac
        context.debug("PEAP cryptobinding request: subtype 0, nonce \(UnsafeDiagnostics.sensitive(req.nonce.prefix(4).hex)), server MAC \(UnsafeDiagnostics.sensitive(req.mac.prefix(4).hex)), ours \(UnsafeDiagnostics.sensitive(want.prefix(4).hex))")
        context.debug("PEAP cryptobinding request: server MAC \(valid ? "VALID" : "MISMATCH (ISK/tunnel key differ from server)"); inner keys \(innerKeys == nil ? "absent" : "present"), ISK order \(context.peapISKSwapped ? "recv|send" : "send|recv")")
        var nonce = req.nonce
        nonce[nonce.endIndex - 1] |= 1
        let mac = PEAPCryptobinding.compoundMAC(
            cmk: cmk, tlvWithZeroMAC: PEAPCryptobinding.tlv(subType: 1, nonce: nonce, mac: zero), outerTLVData: startOuterTLV)
        msk = PEAPCryptobinding.compoundSessionKey(ipmk: ipmk).prefix(64)
        mskSource = "peap-csk"
        return PEAPCryptobinding.tlv(subType: 1, nonce: nonce, mac: mac)
    }

    public private(set) var failureReason: String?
    private func fail(_ m: String) { failureReason = m }
}
