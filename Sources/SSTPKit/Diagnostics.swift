import Foundation

/// Process-wide switch for diagnostics that are unsafe in production. Off by default and never enabled by the
/// menu bar app. While off, logs carry no key fingerprints, no raw protocol dumps and no nonces/MACs, and the
/// TLS key log, hash/HLAK overrides, PEAP experiments and certificate-validation bypass are unavailable in the CLI.
public enum UnsafeDiagnostics {
    nonisolated(unsafe) public static var enabled = false

    /// Returns `value` only in unsafe-diagnostic mode, otherwise a fixed placeholder.
    public static func sensitive(_ value: @autoclosure () -> String) -> String {
        enabled ? value() : "<redacted>"
    }
}

public enum SSTPKitInfo {
    public static let version = "0.2.0"
}
