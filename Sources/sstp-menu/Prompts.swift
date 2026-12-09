import AppKit

enum Prompts {
    static func activate() { NSApp.activate(ignoringOtherApps: true) }

    static func error(_ title: String, _ detail: String) {
        activate()
        let a = NSAlert()
        a.alertStyle = .warning
        a.messageText = title
        a.informativeText = detail
        a.runModal()
    }

    /// MFA / OTP / push prompt from the server. Returns nil on cancel.
    static func challenge(_ prompt: String) -> String? {
        activate()
        let a = NSAlert()
        let lower = prompt.lowercased()
        let isPush = lower.contains("push") || lower.contains("approve") || lower.contains("notification")
        a.messageText = isPush ? "Approve the push notification" : "Additional authentication required"
        a.informativeText = prompt.isEmpty ? "Approve the request on your device, then continue." : prompt
        var field: NSTextField?
        if !isPush {
            let f = NSTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
            a.accessoryView = f
            a.window.initialFirstResponder = f
            field = f
        }
        a.addButton(withTitle: isPush ? "Continue" : "Submit")
        a.addButton(withTitle: "Cancel")
        guard a.runModal() == .alertFirstButtonReturn else { return nil }
        return field?.stringValue ?? ""
    }

    /// Asks for a password; `remember` reports the checkbox. Returns nil on cancel.
    static func password(for profile: String, user: String) -> (String, Bool)? {
        activate()
        let a = NSAlert()
        a.messageText = "Password for \(profile)"
        a.informativeText = "User: \(user)"
        let f = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        let box = NSButton(checkboxWithTitle: "Remember in my login keychain", target: nil, action: nil)
        box.state = .on
        let stack = NSStackView(views: [f, box])
        stack.orientation = .vertical; stack.alignment = .leading
        stack.frame = NSRect(x: 0, y: 0, width: 260, height: 50)
        a.accessoryView = stack
        a.window.initialFirstResponder = f
        a.addButton(withTitle: "Connect")
        a.addButton(withTitle: "Cancel")
        guard a.runModal() == .alertFirstButtonReturn, !f.stringValue.isEmpty else { return nil }
        return (f.stringValue, box.state == .on)
    }
}

final class LogWindow: NSObject {
    private var window: NSWindow?
    private let textView = NSTextView()

    func show(text: String) {
        if window == nil {
            let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 720, height: 420))
            scroll.hasVerticalScroller = true
            scroll.autoresizingMask = [.width, .height]
            textView.isEditable = false
            textView.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
            textView.autoresizingMask = [.width]
            scroll.documentView = textView
            let w = NSWindow(contentRect: scroll.frame, styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false)
            w.title = "SSTP Client Log"
            w.contentView = scroll
            w.isReleasedWhenClosed = false
            w.center()
            window = w
        }
        textView.string = text
        textView.scrollToEndOfDocument(nil)
        window?.makeKeyAndOrderFront(nil)
        Prompts.activate()
    }

    func update(text: String) {
        guard let w = window, w.isVisible else { return }
        textView.string = text
        textView.scrollToEndOfDocument(nil)
    }
}
