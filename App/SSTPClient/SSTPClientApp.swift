import SwiftUI
import NetworkExtension

@main
struct SSTPClientApp: App {
    @StateObject private var vpn = VPNController()
    var body: some Scene {
        MenuBarExtra("SSTP", systemImage: vpn.connected ? "lock.shield.fill" : "lock.shield") {
            VPNView().environmentObject(vpn)
        }
        .menuBarExtraStyle(.window)
    }
}

@MainActor
final class VPNController: ObservableObject {
    @Published var status: NEVPNStatus = .invalid
    @AppStorage("server") var server = ""
    @AppStorage("username") var username = ""
    @AppStorage("insecure") var insecure = false
    @Published var message = ""
    private var manager: NETunnelProviderManager?
    var connected: Bool { status == .connected }

    init() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, _ in
            Task { @MainActor in
                guard let self else { return }
                self.manager = managers?.first
                self.observe()
            }
        }
    }

    private func observe() {
        guard let m = manager else { return }
        status = m.connection.status
        NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: m.connection, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.status = m.connection.status }
        }
    }

    func connect(password: String) async {
        CredentialStore.save(account: username, password: password)
        let m = manager ?? NETunnelProviderManager()
        let p = NETunnelProviderProtocol()
        p.providerBundleIdentifier = Keys.providerBundleID
        p.serverAddress = server
        p.providerConfiguration = ["username": username, "insecure": insecure]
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
}

struct VPNView: View {
    @EnvironmentObject var vpn: VPNController
    @State private var password = ""
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Status: \(String(describing: vpn.status))").font(.headline)
            TextField("Server (host)", text: $vpn.server)
            TextField("Username", text: $vpn.username)
            SecureField("Password", text: $password)
            Toggle("Skip certificate validation (testing only)", isOn: $vpn.insecure)
            if !vpn.message.isEmpty { Text(vpn.message).foregroundStyle(.red).font(.caption) }
            HStack {
                Button("Connect") { Task { await vpn.connect(password: password); password = "" } }
                    .disabled(vpn.connected || vpn.server.isEmpty)
                Button("Disconnect") { vpn.disconnect() }.disabled(vpn.status == .disconnected || vpn.status == .invalid)
                Spacer()
                Button("Quit") { NSApplication.shared.terminate(nil) }
            }
        }
        .padding().frame(width: 320)
    }
}
