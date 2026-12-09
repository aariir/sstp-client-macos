import AppKit

// Menu bar only (LSUIElement); no windows until the user opens one. Plain AppKit on purpose: it builds with
// `swift build` on the Command Line Tools (SwiftUI macros need a full Xcode) and needs no entitlements.
let app = NSApplication.shared
let controller = AppController()
app.delegate = controller
app.setActivationPolicy(.accessory)
app.run()
