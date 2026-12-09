import SwiftUI
import NetworkExtension

@main
struct SSTPClientApp: App {
    @StateObject private var vpn = VPNController()
    var body: some Scene {
        MenuBarExtra("SSTP", systemImage: vpn.status == .connected ? "lock.shield.fill" : "lock.shield") {
            VPNView().environmentObject(vpn)
        }
        .menuBarExtraStyle(.window)
    }
}

@MainActor
final class VPNController: ObservableObject {
    @Published var status: NEVPNStatus = .invalid
    @Published var settings: TunnelSettings
    @Published var message = ""
    @Published var prompt: String?
    private var manager: NETunnelProviderManager?
    private var pollTimer: Timer?
    private static let defaultsKey = "tunnelSettings"

    init() {
        if let d = UserDefaults.standard.data(forKey: Self.defaultsKey),
           let s = try? JSONDecoder().decode(TunnelSettings.self, from: d) { settings = s } else { settings = TunnelSettings() }
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, _ in
            Task { @MainActor in
                guard let self else { return }
                self.manager = managers?.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Keys.providerBundleID }
                self.observe()
            }
        }
    }

    var hasSavedPassword: Bool { !settings.username.isEmpty && CredentialStore.exists(account: settings.username) }

    private func observe() {
        guard let m = manager else { return }
        status = m.connection.status
        NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: m.connection, queue: .main) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.status = m.connection.status
                self.updatePolling()
            }
        }
    }

    /// Polls the extension for OTP/MFA prompts while it is connecting (or reconnecting).
    private func updatePolling() {
        let active = status == .connecting || status == .reasserting
        if active, pollTimer == nil {
            pollTimer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
                Task { @MainActor in self?.poll() }
            }
        } else if !active {
            pollTimer?.invalidate(); pollTimer = nil; prompt = nil
        }
    }

    private func send(_ msg: ProviderMessage, _ handler: @escaping (ProviderReply?) -> Void) {
        guard let session = manager?.connection as? NETunnelProviderSession, let data = try? JSONEncoder().encode(msg) else { return handler(nil) }
        do {
            try session.sendProviderMessage(data) { reply in
                handler(reply.flatMap { try? JSONDecoder().decode(ProviderReply.self, from: $0) })
            }
        } catch { handler(nil) }
    }

    private func poll() {
        send(.poll) { [weak self] reply in
            Task { @MainActor in if self?.prompt != reply?.prompt { self?.prompt = reply?.prompt } }
        }
    }

    func answer(_ text: String?) {
        prompt = nil
        send(.answer(text)) { _ in }
    }

    /// Saves settings and password, installs/updates the VPN profile (shown in System Settings > VPN) and starts it.
    func connect(password: String) async {
        if let d = try? JSONEncoder().encode(settings) { UserDefaults.standard.set(d, forKey: Self.defaultsKey) }
        var ref: Data?
        if !password.isEmpty { ref = CredentialStore.save(account: settings.username, password: password) }
        guard hasSavedPassword else { message = "Enter your password"; return }
        let m = manager ?? NETunnelProviderManager()
        let p = NETunnelProviderProtocol()
        p.providerBundleIdentifier = Keys.providerBundleID
        p.serverAddress = settings.server
        p.providerConfiguration = settings.providerConfiguration
        if let ref { p.passwordReference = ref }
        m.protocolConfiguration = p
        m.localizedDescription = "SSTP Client"
        m.isEnabled = true
        do {
            try await m.saveToPreferences()
            try await m.loadFromPreferences()
            manager = m
            observe()
            try m.connection.startVPNTunnel()
            message = ""
        } catch { message = error.localizedDescription }
    }

    func disconnect() { manager?.connection.stopVPNTunnel() }

    func showLog() {
        send(.log) { [weak self] reply in
            Task { @MainActor in self?.message = (reply?.log ?? []).suffix(8).joined(separator: "\n") }
        }
    }
}

struct VPNView: View {
    @EnvironmentObject var vpn: VPNController
    @State private var password = ""
    @State private var otp = ""
    @State private var routes = ""
    @State private var dns = ""
    @State private var domains = ""

    private func list(_ s: String) -> [String] {
        s.split { $0 == "," || $0 == " " || $0 == "\n" }.map(String.init)
    }

    private var statusText: String {
        switch vpn.status {
        case .connected: return "Connected"
        case .connecting: return "Connecting…"
        case .reasserting: return "Reconnecting…"
        case .disconnecting: return "Disconnecting…"
        case .disconnected: return "Disconnected"
        default: return "Not configured"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(statusText).font(.headline)
            if let prompt = vpn.prompt {
                GroupBox("Server asks") {
                    VStack(alignment: .leading) {
                        Text(prompt).font(.callout)
                        SecureField("Code / response", text: $otp).onSubmit { vpn.answer(otp); otp = "" }
                        HStack {
                            Button("Submit") { vpn.answer(otp); otp = "" }
                            Button("Cancel") { vpn.answer(nil); otp = "" }
                        }
                    }
                }
            }
            TextField("Server (host name)", text: $vpn.settings.server)
            TextField("Username", text: $vpn.settings.username)
            SecureField(vpn.hasSavedPassword ? "Password (saved in Keychain)" : "Password", text: $password)
            Picker("Auth", selection: $vpn.settings.auth) {
                Text("Auto").tag("any"); Text("EAP").tag("eap"); Text("MS-CHAPv2").tag("mschapv2")
            }.pickerStyle(.segmented)
            Toggle("Route everything through the VPN", isOn: $vpn.settings.defaultRoute)
            TextField("Split routes (CIDR, comma separated)", text: $routes)
            TextField("DNS servers (blank = from server)", text: $dns)
            TextField("DNS match domains (blank = all)", text: $domains)
            Toggle("Skip certificate validation (testing only)", isOn: $vpn.settings.insecure)
            if !vpn.message.isEmpty { Text(vpn.message).foregroundStyle(.red).font(.caption).textSelection(.enabled) }
            HStack {
                Button("Connect") {
                    vpn.settings.routes = list(routes); vpn.settings.dns = list(dns); vpn.settings.dnsDomains = list(domains)
                    Task { await vpn.connect(password: password); password = "" }
                }
                .disabled(vpn.settings.server.isEmpty || vpn.settings.username.isEmpty || vpn.status == .connected || vpn.status == .connecting)
                Button("Disconnect") { vpn.disconnect() }.disabled(vpn.status == .disconnected || vpn.status == .invalid)
                Button("Log") { vpn.showLog() }
                Spacer()
                Button("Quit") { NSApplication.shared.terminate(nil) }
            }
        }
        .padding().frame(width: 360)
        .onAppear {
            routes = vpn.settings.routes.joined(separator: ", ")
            dns = vpn.settings.dns.joined(separator: ", ")
            domains = vpn.settings.dnsDomains.joined(separator: ", ")
        }
    }
}
