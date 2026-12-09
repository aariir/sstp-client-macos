import AppKit
import SSTPSupport

final class ProfileEditor: NSObject, NSWindowDelegate {
    private let store: ProfileStore
    private var profiles: [Profile]
    private let onChange: ([Profile]) -> Void
    private var window: NSWindow?
    private var index = 0

    private let picker = NSPopUpButton()
    private let name = NSTextField(), server = NSTextField(), port = NSTextField(), user = NSTextField()
    private let password = NSSecureTextField()
    private let auth = NSPopUpButton()
    private let defaultRoute = NSButton(checkboxWithTitle: "Route all traffic through the VPN", target: nil, action: nil)
    private let routes = NSTextField(), dns = NSTextField(), domains = NSTextField(), mtu = NSTextField(), pin = NSTextField()
    private let auto = NSButton(checkboxWithTitle: "Reconnect automatically if the tunnel drops", target: nil, action: nil)

    init(store: ProfileStore, profiles: [Profile], onChange: @escaping ([Profile]) -> Void) {
        self.store = store; self.profiles = profiles; self.onChange = onChange
    }

    func show(selecting id: UUID? = nil) {
        if window == nil { build() }
        if let id, let i = profiles.firstIndex(where: { $0.id == id }) { index = i }
        if profiles.isEmpty { profiles.append(newProfile()) }
        reloadPicker(); load(profiles[min(index, profiles.count - 1)])
        window?.makeKeyAndOrderFront(nil)
        Prompts.activate()
    }

    func replace(_ p: [Profile]) { profiles = p }

    private func newProfile() -> Profile { var p = Profile(); p.name = "New profile"; return p }

    private func build() {
        auth.addItems(withTitles: Profile.Auth.allCases.map(\.rawValue))
        picker.target = self; picker.action = #selector(pick)
        routes.placeholderString = "10.0.0.0/8, 192.168.10.0/24"
        dns.placeholderString = "optional, e.g. 10.0.0.53 (default: from server)"
        domains.placeholderString = "optional split-DNS domains, e.g. corp.example"
        pin.placeholderString = "optional SHA-256 of the server certificate (hex)"
        password.placeholderString = "leave empty to keep the saved password"
        func row(_ l: String, _ v: NSView) -> [NSView] { [NSTextField(labelWithString: l), v] }
        let newB = NSButton(title: "New", target: self, action: #selector(add))
        let delB = NSButton(title: "Delete", target: self, action: #selector(remove))
        let save = NSButton(title: "Save", target: self, action: #selector(saveTapped))
        save.keyEquivalent = "\r"
        let top = NSStackView(views: [picker, newB, delB])
        let grid = NSGridView(views: [
            row("Profile", top), row("Name", name), row("Server", server), row("Port", port), row("Username", user),
            row("Password", password), row("Authentication", auth), row("", defaultRoute), row("Routes (CIDR)", routes),
            row("DNS servers", dns), row("DNS domains", domains), row("MTU", mtu), row("Pin", pin), row("", auto), row("", save),
        ])
        grid.column(at: 0).xPlacement = .trailing
        grid.rowSpacing = 8; grid.columnSpacing = 10
        for r in 1..<grid.numberOfRows { if let c = grid.cell(atColumnIndex: 1, rowIndex: r).contentView as? NSTextField, c.isEditable { c.widthAnchor.constraint(equalToConstant: 340).isActive = true } }
        let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 520, height: 460), styleMask: [.titled, .closable], backing: .buffered, defer: false)
        w.title = "SSTP Client Profiles"
        let host = NSView()
        grid.translatesAutoresizingMaskIntoConstraints = false
        host.addSubview(grid)
        NSLayoutConstraint.activate([
            grid.leadingAnchor.constraint(equalTo: host.leadingAnchor, constant: 20),
            grid.trailingAnchor.constraint(equalTo: host.trailingAnchor, constant: -20),
            grid.topAnchor.constraint(equalTo: host.topAnchor, constant: 20),
            grid.bottomAnchor.constraint(equalTo: host.bottomAnchor, constant: -20),
        ])
        w.contentView = host
        w.isReleasedWhenClosed = false
        w.delegate = self
        w.center()
        window = w
    }

    private func reloadPicker() {
        picker.removeAllItems()
        picker.addItems(withTitles: profiles.map { $0.name })
        picker.selectItem(at: min(index, profiles.count - 1))
    }

    private func load(_ p: Profile) {
        name.stringValue = p.name; server.stringValue = p.server; port.stringValue = String(p.port); user.stringValue = p.username
        password.stringValue = ""
        auth.selectItem(withTitle: p.auth.rawValue)
        defaultRoute.state = p.defaultRoute ? .on : .off
        routes.stringValue = p.routes.joined(separator: ", "); dns.stringValue = p.dns.joined(separator: ", ")
        domains.stringValue = p.dnsDomains.joined(separator: ", "); mtu.stringValue = String(p.mtu); pin.stringValue = p.pinSHA256
        auto.state = p.autoReconnect ? .on : .off
    }

    private func collect() -> Profile {
        var p = profiles[index]
        p.name = name.stringValue.trimmingCharacters(in: .whitespaces)
        p.server = server.stringValue.trimmingCharacters(in: .whitespaces)
        p.port = Int(port.stringValue) ?? 0
        p.username = user.stringValue
        p.auth = Profile.Auth(rawValue: auth.titleOfSelectedItem ?? "") ?? .eap
        p.defaultRoute = defaultRoute.state == .on
        p.routes = Profile.parseList(routes.stringValue); p.dns = Profile.parseList(dns.stringValue)
        p.dnsDomains = Profile.parseList(domains.stringValue)
        p.mtu = Int(mtu.stringValue) ?? 0
        p.pinSHA256 = pin.stringValue.trimmingCharacters(in: .whitespaces)
        p.autoReconnect = auto.state == .on
        return p
    }

    @objc private func pick() { index = picker.indexOfSelectedItem; load(profiles[index]) }

    @objc private func add() {
        profiles.append(newProfile()); index = profiles.count - 1
        reloadPicker(); load(profiles[index])
    }

    @objc private func remove() {
        KeychainPassword.delete(profiles[index].id)
        profiles.remove(at: index)
        index = max(0, index - 1)
        if profiles.isEmpty { profiles.append(newProfile()) }
        persist(); reloadPicker(); load(profiles[index])
    }

    @objc private func saveTapped() {
        let p = collect()
        let problems = p.validate()
        guard problems.isEmpty else { return Prompts.error("Profile is not valid", problems.joined(separator: "\n")) }
        profiles[index] = p
        if !password.stringValue.isEmpty {
            if !KeychainPassword.set(p.id, password: password.stringValue) { Prompts.error("Keychain", "Could not store the password in your login keychain.") }
            password.stringValue = ""
        }
        persist(); reloadPicker()
    }

    private func persist() {
        do { try store.save(profiles) } catch { Prompts.error("Could not save profiles", "\(error)") }
        onChange(profiles)
    }
}
