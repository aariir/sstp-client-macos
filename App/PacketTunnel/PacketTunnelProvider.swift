import NetworkExtension
import SSTPKit

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var connection: SSTPConnection?
    private var startCompletion: ((Error?) -> Void)?
    private var retries = 0
    private var config: SSTPConfiguration?
    private var userStopped = false
    private let queue = DispatchQueue(label: "sstp.provider")

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let server = proto.serverAddress,
              let user = proto.providerConfiguration?["username"] as? String,
              let password = CredentialStore.load(account: user) else {
            return completionHandler(NSError(domain: "SSTP", code: 1, userInfo: [NSLocalizedDescriptionKey: "Missing server or credentials"]))
        }
        let insecure = proto.providerConfiguration?["insecure"] as? Bool ?? false
        let policy: ServerTrustPolicy = insecure ? .insecure : .system(hostname: server)
        // No UI in an extension: OTP/MFA prompts are not possible yet; see README (EAP/MFA section).
        let ppp = PPPConfig(userName: user, password: password, trustPolicy: policy,
                            challengeHandler: { _, done in done(nil) })
        config = SSTPConfiguration(host: server, ppp: ppp, trustPolicy: policy)
        startCompletion = completionHandler
        connect()
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        userStopped = true
        connection?.stop()
        completionHandler()
    }

    private func connect() {
        guard let config else { return }
        let c = SSTPConnection(configuration: config, queue: queue)
        connection = c
        c.onState = { [weak self] s in self?.handle(s) }
        c.onIPPacket = { [weak self] pkt in
            let v = (pkt.first ?? 0) >> 4
            self?.packetFlow.writePackets([pkt], withProtocols: [NSNumber(value: v == 6 ? AF_INET6 : AF_INET)])
        }
        c.start()
    }

    private func handle(_ state: SSTPConnectionState) {
        switch state {
        case .connected(let ip):
            retries = 0
            let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: config?.host ?? "0.0.0.0")
            let v4 = NEIPv4Settings(addresses: [ip.address.description], subnetMasks: ["255.255.255.255"])
            v4.includedRoutes = [NEIPv4Route.default()]
            settings.ipv4Settings = v4
            settings.mtu = NSNumber(value: ip.mtu)
            if !ip.dns.isEmpty { settings.dnsSettings = NEDNSSettings(servers: ip.dns.map { $0.description }) }
            setTunnelNetworkSettings(settings) { [weak self] err in
                self?.startCompletion?(err); self?.startCompletion = nil
                if err == nil { self?.readPackets() }
            }
        case .disconnected(let reason):
            if let cb = startCompletion {
                startCompletion = nil
                return cb(NSError(domain: "SSTP", code: 2, userInfo: [NSLocalizedDescriptionKey: reason ?? "disconnected"]))
            }
            if userStopped { return }
            retries += 1
            if retries > 5 { return cancelTunnelWithError(NSError(domain: "SSTP", code: 3, userInfo: [NSLocalizedDescriptionKey: reason ?? "disconnected"])) }
            queue.asyncAfter(deadline: .now() + Double(min(30, 1 << retries))) { [weak self] in
                guard let self, !self.userStopped else { return }
                self.connect()
            }
        default: break
        }
    }

    private func readPackets() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            packets.forEach { self.connection?.send(ipPacket: $0) }
            self.readPackets()
        }
    }
}
