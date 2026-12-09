import AppKit
import SSTPKit
import SSTPSupport

final class AppController: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let store = ProfileStore(directory: ProfileStore.defaultDirectory())
    private var profiles: [Profile] = []
    private var session: TunnelSession?
    private var active: Profile?
    private var state: TunnelSession.State?
    private var logLines: [String] = []
    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    private let logWindow = LogWindow()
    private var editor: ProfileEditor!
    private let helperPath = HelperLocator.defaultPath()

    func applicationDidFinishLaunching(_ notification: Notification) {
        do { profiles = try store.load() } catch { appendLog("could not read profiles: \(error)") }
        editor = ProfileEditor(store: store, profiles: profiles) { [weak self] p in self?.profiles = p }
        let menu = NSMenu()
        menu.delegate = self
        statusItem.menu = menu
        refreshIcon()
        appendLog("sstp-menu started; helper: \(helperPath ?? "NOT FOUND")")
        if profiles.isEmpty { editor.show() }
    }

    // MARK: status

    private var isBusy: Bool { session != nil }

    private var statusText: String {
        guard let s = state else { return "Not connected" }
        let name = active?.name ?? ""
        switch s {
        case .elevating: return "Waiting for administrator authorization…"
        case .connecting: return "Connecting to \(name)…"
        case .authenticating: return "Authenticating (\(name))…"
        case .connected(let a): return "Connected to \(name) (\(a))"
        case .reconnecting(let n, let sec): return "Reconnecting to \(name) in \(sec)s (attempt \(n))"
        case .stopped(let e): return e.map { "Disconnected: \($0)" } ?? "Not connected"
        }
    }

    private func refreshIcon() {
        var symbol = "lock.open"
        if let s = state {
            switch s {
            case .connected: symbol = "lock.shield.fill"
            case .elevating, .connecting, .authenticating, .reconnecting: symbol = "arrow.triangle.2.circlepath"
            case .stopped(let e): symbol = e == nil ? "lock.open" : "exclamationmark.triangle"
            }
        }
        let img = NSImage(systemSymbolName: symbol, accessibilityDescription: statusText)
        img?.isTemplate = true
        statusItem.button?.image = img
        statusItem.button?.toolTip = statusText
    }

    // MARK: menu

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        let st = NSMenuItem(title: statusText, action: nil, keyEquivalent: "")
        st.isEnabled = false
        menu.addItem(st)
        menu.addItem(.separator())
        if isBusy {
            let item = NSMenuItem(title: "Disconnect", action: #selector(disconnect), keyEquivalent: "")
            item.target = self
            menu.addItem(item)
        } else if profiles.isEmpty {
            let none = NSMenuItem(title: "No profiles yet", action: nil, keyEquivalent: ""); none.isEnabled = false
            menu.addItem(none)
        } else {
            for p in profiles {
                let item = NSMenuItem(title: "Connect: \(p.name)", action: #selector(connect(_:)), keyEquivalent: "")
                item.target = self; item.representedObject = p.id
                menu.addItem(item)
            }
        }
        menu.addItem(.separator())
        for (title, sel) in [("Profiles…", #selector(openEditor)), ("Show Log…", #selector(showLog)), ("Copy Diagnostics", #selector(copyDiagnostics))] {
            let item = NSMenuItem(title: title, action: sel, keyEquivalent: ""); item.target = self; menu.addItem(item)
        }
        menu.addItem(.separator())
        let quit = NSMenuItem(title: "Quit", action: #selector(quit), keyEquivalent: "q"); quit.target = self
        menu.addItem(quit)
    }

    @objc private func openEditor() { editor.replace(profiles); editor.show() }
    @objc private func showLog() { logWindow.show(text: logLines.joined(separator: "\n")) }

    @objc private func connect(_ sender: NSMenuItem) {
        guard !isBusy, let id = sender.representedObject as? UUID, let p = profiles.first(where: { $0.id == id }) else { return }
        let problems = p.validate()
        guard problems.isEmpty else {
            Prompts.error("Profile is not valid", problems.joined(separator: "\n"))
            editor.replace(profiles); editor.show(selecting: id)
            return
        }
        var pw = KeychainPassword.get(p.id)
        if pw == nil {
            guard let (entered, remember) = Prompts.password(for: p.name, user: p.username) else { return }
            pw = entered
            if remember { KeychainPassword.set(p.id, password: entered) }
        }
        let s = TunnelSession(profile: p, password: pw!, helperPath: helperPath)
        s.onLog = { [weak self] in self?.appendLog($0) }
        s.onChallenge = { [weak self] prompt, done in
            self?.appendLog("server asked: \(prompt)")
            done(Prompts.challenge(prompt))
        }
        s.onState = { [weak self] st in self?.handle(st, from: s) }
        session = s; active = p; state = .elevating
        refreshIcon()
        appendLog("connecting profile '\(p.name)'")
        s.start()
    }

    private func handle(_ st: TunnelSession.State, from s: TunnelSession) {
        guard s === session else { return }
        state = st
        appendLog("state: \(statusText)")
        if case .stopped(let err) = st {
            session = nil
            if let err { Prompts.error("VPN disconnected", err) }
        }
        refreshIcon()
    }

    @objc private func disconnect() { session?.stop() }

    @objc private func quit() {
        guard let s = session else { return NSApp.terminate(nil) }
        // Let the helper remove routes/DNS before exiting.
        let previous = s.onState
        s.onState = { st in
            previous?(st)
            if case .stopped = st { NSApp.terminate(nil) }
        }
        s.stop()
    }

    // MARK: log and diagnostics

    private func appendLog(_ line: String) {
        let f = DateFormatter(); f.dateFormat = "HH:mm:ss"
        logLines.append("\(f.string(from: Date())) \(line)")
        if logLines.count > 1000 { logLines.removeFirst(logLines.count - 1000) }
        logWindow.update(text: logLines.joined(separator: "\n"))
    }

    @objc private func copyDiagnostics() {
        var out = ["SSTP Client diagnostics (secrets and host names removed)",
                   "macOS: \(ProcessInfo.processInfo.operatingSystemVersionString)",
                   "helper: \(helperPath ?? "not found")",
                   "state: \(statusText)"]
        if let h = helperPath { out.append("helper checks: \((try? HelperLocator.validate(path: h))?.joined(separator: "; ") ?? "FAILED") ") }
        if let p = active ?? profiles.first {
            out.append("profile: auth=\(p.auth.rawValue) port=\(p.port) mtu=\(p.mtu) defaultRoute=\(p.defaultRoute) routes=\(p.routes.count) dns=\(p.dns.count) pinned=\(!p.pinSHA256.isEmpty) autoReconnect=\(p.autoReconnect)")
        }
        var body = logLines.suffix(300).joined(separator: "\n")
        for p in profiles {
            for secret in [p.server, p.username] where !secret.isEmpty { body = body.replacingOccurrences(of: secret, with: "<redacted>") }
        }
        out.append("--- log ---"); out.append(body)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(out.joined(separator: "\n"), forType: .string)
        appendLog("diagnostics copied to clipboard")
    }
}
