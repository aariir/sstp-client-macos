# sstp-client-macos

SSTP VPN client for macOS 26+, including EAP/MFA.
The whole stack (TLS transport, SSTP, PPP, EAP, MS-CHAPv2) is userspace Swift

## Architecture

| Target | Role |
|---|---|
| `SSTPKit` | Protocol core: `SSTP/` (HTTP `SSTP_DUPLEX_POST` upgrade, codec, state machine, crypto binding), `PPP/` (LCP, CHAP, EAP, IPCP), `EAP/` (EAP-MSCHAPv2, PEAPv0, EAP-GTC/OTP, pluggable `EAPMethodFactory`), `TLS/` (minimal TLS 1.2 client for the PEAP tunnel, trust policy), `Crypto/` (MD4, MS-CHAPv2, MPPE keys), `IP/` (helper line protocol, MSS clamp) |
| `SSTPSupport` | utun + SCM_RIGHTS fd passing, `ifconfig`/`route`/`scutil` network setup, privileged helper (client/server/locator), profiles, Keychain, `TunnelSession` (reconnect) |
| `sstp-cli` | CLI harness and data path; doubles as the privileged helper (`--helper`, `--helper-connect`) |
| `sstp-menu` | AppKit `NSStatusItem` menu bar app, no entitlements; `scripts/make-app.sh` builds `dist/SSTP Client.app` |
| `sstp-tests` | Unit tests (custom runner; XCTest not needed) |

## Security model
- Connection (TLS/PPP/EAP) runs as the **normal user**, so CAs trusted in the login keychain work.
- Only a minimal helper runs as root (`sudo` for the CLI; `sudo -n` then `osascript ... with administrator privileges` for the app). 
- Limitation: an unsigned helper cannot prove its integrity against malware running as the same user.

## Build, test, run
```
swift build
swift run sstp-cli vpn.example.com -u username --auth eap --default-route --verbose
scripts/make-app.sh [--sign [IDENTITY]] && open "dist/SSTP Client.app"
```
| Flag | Meaning |
|---|---|
| `-u USER`, `--password-stdin` (or `$SSTP_PASSWORD`, or prompt), `--port`, `--auth eap\|mschapv2\|any` | credentials (no `-p`: it leaks via `ps`), port, method |
| `--routes CIDR,...`, `--default-route` | split tunnel / full tunnel (host route to server kept) |
| `--dns IP,...`, `--dns-domain d,...`, `--no-dns`, `--mtu N` | DNS and MTU (576-9000) |
| `--pin SHA256` | additionally require this leaf SHA-256 |
| `--no-tun`, `--no-helper` |  |
| `--cleanup` | remove routes/DNS left behind by a crashed helper (asks for sudo) |
| `--verbose`, `--version` | secret-free logging; version |
| `--unsafe-diagnostics` + `--insecure`, `--tls-keylog F`, `--hash`, `--hlak`, `--peap-cb`, `--peap-isk` | interop experiments only, loud warning, may expose key material |

## Known limitations
- Limitations: IPv4 only; no EAP-TLS/IPv6CP; PEAP uses an in-house TLS 1.2 client (RSA key exchange + AES-CBC only, fails with a clear error otherwise); not in System Settings > VPN; admin elevation per connect; the helper cannot prove its integrity if the app bundle is user-writable; builds are not notarized. The earlier Network Extension/SwiftUI prototype was removed from the tree (git history keeps it). Details: [docs/APPS.md](docs/APPS.md).

## License
MIT, see `LICENSE`.
