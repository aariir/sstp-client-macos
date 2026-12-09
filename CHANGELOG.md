# Changelog

## 0.2.0 (unreleased, hardening)
- Removed the unbuilt SwiftUI/XcodeGen/Network Extension `App/` prototype (still in git history).
- CLI: `-p` removed; `--password-stdin`; empty passwords rejected; `$SSTP_PASSWORD` cleared after reading; `--version`.
- Unsafe/diagnostic options (`--insecure`, `--tls-keylog`, `--hash`, `--hlak`, `--peap-cb`, `--peap-isk`) now need `--unsafe-diagnostics` and print a warning. Key fingerprints, MACs, nonces and TLV bodies are redacted from logs unless enabled.
- `sstp-cli --cleanup` and state files in `/var/run` recover routes/DNS after a helper crash.
- Helper: peer credential check in both directions, `sudo -n` only for a root-owned helper, safe quoting for shell and AppleScript layers.
- TLS: cap on handshake message size. New parser fuzz/robustness tests.
- `make-app.sh`: hardened runtime signing, version from source, stripped and deterministic output, LICENSE bundled, macOS 26 minimum.
- CI workflow, SECURITY.md.

## 0.1.0
- Initial protocol core, CLI with privilege-split helper, AppKit menu bar app.
