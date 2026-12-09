import NetworkExtension
import SSTPKit

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var connection: SSTPConnection?
    private var startCompletion: ((Error?) -> Void)?
    private var retries = 0
    private var config: SSTPConfiguration?
    private var settings = TunnelSettings()
    private var userStopped = false
    private var reading = false
    private let queue = DispatchQueue(label: "sstp.provider")

    // MFA prompt state, touched on `queue` only.
    private var pendingPrompt: String?
    private var pendingAnswer: ((String?) -> Void)?
    private var logLines: [String] = []

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let s = TunnelSettings(providerConfiguration: proto.providerConfiguration), !s.server.isEmpty,
              let password = CredentialStore.load(account: s.username) else {
            return completionHandler(Self.error(1, "Missing server settings or credentials"))
        }
        settings = s
        let policy: ServerTrustPolicy = s.insecure ? .insecure : .system(hostname: s.server)
        let methods: [PPPAuthMethod] = s.auth == "eap" ? [.eap] : s.auth == "mschapv2" ? [.mschapv2] : [.eap, .mschapv2]
        let ppp = PPPConfig(userName: s.username, password: password, authMethods: methods, trustPolicy: policy,
                            challengeHandler: { [weak self] prompt, done in self?.queue.async { self?.ask(prompt, done) } },
                            notificationHandler: { [weak self] text in self?.queue.async { self?.log("server: \(text)") } })
        config = SSTPConfiguration(host: s.server, ppp: ppp, trustPolicy: policy)
        startCompletion = completionHandler
        queue.async { self.connect() }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async {
            self.userStopped = true
            self.pendingAnswer?(nil); self.pendingAnswer = nil; self.pendingPrompt = nil
            self.connection?.stop()
            completionHandler()
        }
    }

    // MARK: app channel

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        guard let msg = try? JSONDecoder().decode(ProviderMessage.self, from: messageData) else { return completionHandler?(nil) ?? () }
        queue.async {
            var reply = ProviderReply()
            switch msg {
            case .poll: reply.prompt = self.pendingPrompt
            case .answer(let text):
                let done = self.pendingAnswer
                self.pendingAnswer = nil; self.pendingPrompt = nil
                done?(text)
            case .log: reply.log = self.logLines
            }
            completionHandler?(try? JSONEncoder().encode(reply))
        }
    }

    private func ask(_ prompt: String, _ done: @escaping (String?) -> Void) {
        pendingAnswer?(nil)
        pendingPrompt = prompt
        pendingAnswer = done
        log("waiting for user input: \(prompt)")
        // Do not hang forever if the app is not running.
        queue.asyncAfter(deadline: .now() + 120) { [weak self] in
            guard let self, self.pendingPrompt == prompt else { return }
            self.pendingPrompt = nil
            let d = self.pendingAnswer; self.pendingAnswer = nil
            d?(nil)
        }
    }

    private func log(_ line: String) {
        logLines.append(line)
        if logLines.count > 200 { logLines.removeFirst(logLines.count - 200) }
    }

    private static func error(_ code: Int, _ text: String) -> NSError {
        NSError(domain: "SSTP", code: code, userInfo: [NSLocalizedDescriptionKey: text])
    }

    // MARK: connection

    private func connect() {
        guard let config else { return }
        let c = SSTPConnection(configuration: config, queue: queue)
        connection = c
        c.log = { [weak self] in self?.log($0) }
        c.onState = { [weak self] s in self?.handle(s) }
        let mss = settings.mtu - 40
        c.onIPPacket = { [weak self] pkt in
            let out = TCPClamp.clampMSS(pkt, maxMSS: mss)
            self?.packetFlow.writePackets([out], withProtocols: [NSNumber(value: AF_INET)])
        }
        c.start()
    }

    private func networkSettings(_ ip: IPConfig) -> NEPacketTunnelNetworkSettings {
        let ns = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: settings.server)
        let v4 = NEIPv4Settings(addresses: [ip.address.description], subnetMasks: ["255.255.255.255"])
        var routes: [NEIPv4Route] = []
        for cidr in settings.routes {
            let parts = cidr.split(separator: "/")
            guard parts.count == 2, let len = Int(parts[1]), (0...32).contains(len) else { log("ignoring bad route \(cidr)"); continue }
            let mask = len == 0 ? UInt32(0) : UInt32.max << UInt32(32 - len)
            let m = [24, 16, 8, 0].map { String((mask >> UInt32($0)) & 0xff) }.joined(separator: ".")
            routes.append(NEIPv4Route(destinationAddress: String(parts[0]), subnetMask: m))
        }
        if settings.defaultRoute { routes.append(NEIPv4Route.default()) }
        v4.includedRoutes = routes
        ns.ipv4Settings = v4
        ns.mtu = NSNumber(value: settings.mtu)
        let servers = settings.dns.isEmpty ? ip.dns.map { $0.description } : settings.dns
        if !servers.isEmpty {
            let d = NEDNSSettings(servers: servers)
            // An empty match domain sends all DNS through the tunnel; otherwise only the listed domains.
            d.matchDomains = settings.dnsDomains.isEmpty ? (settings.defaultRoute ? [""] : nil) : settings.dnsDomains
            ns.dnsSettings = d
        }
        return ns
    }

    private func handle(_ state: SSTPConnectionState) {
        switch state {
        case .connected(let ip):
            retries = 0
            log("connected: \(ip.address), DNS \(ip.dns.map { $0.description })")
            setTunnelNetworkSettings(networkSettings(ip)) { [weak self] err in
                self?.queue.async {
                    self?.startCompletion?(err); self?.startCompletion = nil
                    if err == nil, self?.reading == false { self?.reading = true; self?.readPackets() }
                }
            }
        case .disconnected(let reason):
            log("disconnected: \(reason ?? "clean")")
            if let cb = startCompletion {
                startCompletion = nil
                return cb(Self.error(2, reason ?? "disconnected"))
            }
            if userStopped { return }
            retries += 1
            if retries > 5 { return cancelTunnelWithError(Self.error(3, reason ?? "disconnected")) }
            queue.asyncAfter(deadline: .now() + Double(min(30, 1 << retries))) { [weak self] in
                guard let self, !self.userStopped else { return }
                self.connect()
            }
        default: break
        }
    }

    private func readPackets() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            let mss = self.settings.mtu - 40
            for (p, proto) in zip(packets, protocols) where proto.int32Value == AF_INET {
                self.connection?.send(ipPacket: TCPClamp.clampMSS(p, maxMSS: mss))
            }
            self.readPackets()
        }
    }
}
