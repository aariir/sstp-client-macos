# sstp-client-macos

Open-source (MIT) SSTP VPN client for macOS 26+ targeting Windows RRAS/NPS servers, including EAP/MFA.
The whole stack (TLS transport, SSTP, PPP, EAP, MS-CHAPv2) is userspace Swift: **no pppd, no GPL code**
(the GPL `sstp-client` was read for behaviour only; nothing is copied).

## Architecture

| Target | Role |
|---|---|
| `SSTPKit` | Protocol core: `SSTP/` (HTTP `SSTP_DUPLEX_POST` upgrade, codec, state machine, crypto binding), `PPP/` (LCP, CHAP, EAP, IPCP), `EAP/` (EAP-MSCHAPv2, PEAPv0, EAP-GTC/OTP, pluggable `EAPMethodFactory`), `TLS/` (minimal TLS 1.2 client for the PEAP tunnel, trust policy), `Crypto/` (MD4, MS-CHAPv2, MPPE keys), `IP/` (helper line protocol, MSS clamp) |
| `SSTPSupport` | utun + SCM_RIGHTS fd passing, `ifconfig`/`route`/`scutil` network setup, privileged helper (client/server/locator), profiles, Keychain, `TunnelSession` (reconnect) |
| `sstp-cli` | CLI harness and data path; doubles as the privileged helper (`--helper`, `--helper-connect`) |
| `sstp-menu` | AppKit `NSStatusItem` menu bar app, no entitlements; `scripts/make-app.sh` builds `dist/SSTP Client.app` |
| `sstp-tests` | Unit tests (custom runner; XCTest not needed) |

## Technologies and protocols
- Swift 6 / SwiftPM; Network.framework (TCP + system TLS for the SSTP channel, `SecTrust` validation, optional leaf SHA-256 pin).
- SSTP per MS-SSTP: call connect/ack, Crypto Binding (nonce, cert hash, HMAC Compound MAC, CMK from PRF+ "SSTP inner method derived CMK", SHA1/SHA256), echo keepalive.
- PPP per RFC 1661 (LCP, IPCP incl. MS DNS options); auth: MS-CHAPv2 (RFC 2759) with MPPE keys (RFC 3079); EAP (RFC 3748): EAP-MSCHAPv2, PEAPv0 (+ MS-PEAP cryptobinding TLV), EAP-GTC/OTP via `ChallengeHandler` (MFA prompt/push). Not implemented: EAP-TLS/TTLS, IPv6CP, CCP.
- In-house TLS 1.2 (RSA kex, AES-CBC) used only inside PEAP; verified against `openssl s_server`.
- Datapath: utun via `com.apple.net.utun_control`, routes/DNS via `route`, `ifconfig`, `scutil` (reversible, only what we added is removed), MSS clamp, default MTU 1400.
- Credentials: login Keychain. Profiles: JSON in Application Support.

## Interop findings (real server)
- The tested server uses **bare EAP-MSCHAPv2 over PPP-EAP**, no PEAP. MSK = MasterSendKey | MasterReceiveKey | 32 zero bytes; HLAK = first 32 bytes of MSK. A wrong or empty MSK gives `CALL_ABORT attr 3 status 0x4`.
- With PEAP, a server Cryptobinding TLV changes the MSK to the Compound Session Key (MS-PEAP); implemented from spec only.
- Diagnostic flags (`--hash`, `--hlak`, `--peap-cb`, `--peap-isk`, `--tls-keylog`, `--insecure`) exist for interop experiments and require `--unsafe-diagnostics`; the menu app never uses them. Details: [docs/INTEROP.md](docs/INTEROP.md).

## Security model
- Connection (TLS/PPP/EAP) runs as the **normal user**, so CAs trusted in the login keychain work; no trust-store changes or pinning needed.
- Only a minimal helper runs as root (`sudo` for the CLI; `sudo -n` then `osascript ... with administrator privileges` for the app). It speaks a validated line protocol (`UTUN`, `ADDR`, `ROUTE`, `HOSTROUTE`, `DEFAULT`, `DNS`, `RESET`, `QUIT`; CIDR/IP checked), accepts a socket only if owned by the invoking uid in a 0700 directory, and removes its routes/DNS when the socket closes or on SIGTERM/SIGHUP. The app requires the helper peer to be uid 0 (LOCAL_PEERCRED).
- Limitation: an unsigned helper cannot prove its integrity against malware running as the same user. Install the app root-owned in `/Applications` to mitigate. See [docs/APPS.md](docs/APPS.md).

## Build, test, run
```
swift build
swift run sstp-tests                                   # unit + parser robustness tests
swift run sstp-cli vpn.example.com -u alice --auth eap --default-route --verbose   # no sudo; helper asks once
scripts/make-app.sh [--sign [IDENTITY]] && open "dist/SSTP Client.app"
```
| Flag | Meaning |
|---|---|
| `-u USER`, `--password-stdin` (or `$SSTP_PASSWORD`, or prompt), `--port`, `--auth eap\|mschapv2\|any` | credentials (no `-p`: it leaks via `ps`), port, method |
| `--routes CIDR,...`, `--default-route` | split tunnel / full tunnel (host route to server kept) |
| `--dns IP,...`, `--dns-domain d,...`, `--no-dns`, `--mtu N` | DNS and MTU (576-9000) |
| `--pin SHA256` | additionally require this leaf SHA-256 |
| `--no-tun`, `--no-helper` | negotiate only; run everything as root (system trust store) |
| `--cleanup` | remove routes/DNS left behind by a crashed helper (asks for sudo) |
| `--verbose`, `--version` | secret-free logging; version |
| `--unsafe-diagnostics` + `--insecure`, `--tls-keylog F`, `--hash`, `--hlak`, `--peap-cb`, `--peap-isk` | interop experiments only, loud warning, may expose key material |

## Status and known limitations
Version 0.2.0: **pre-release, not yet audited**. See [SECURITY.md](SECURITY.md) and [CHANGELOG.md](CHANGELOG.md).
- Verified: unit tests (RFC 2759/3079 vectors, TLS PRF, openssl interop, simulated SSTP/PPP peer, parser fuzzing); CLI incl. helper end to end on one real server (EAP-MSCHAPv2 + MFA push, routes, DNS).
- Unverified: menu bar app elevation/tunnel/dialogs/keychain on a live system; other servers and EAP methods; PEAP and PEAP cryptobinding against real servers.
- Limitations: IPv4 only; no EAP-TLS/IPv6CP; PEAP uses an in-house TLS 1.2 client (RSA key exchange + AES-CBC only, fails with a clear error otherwise); not in System Settings > VPN; admin elevation per connect; the helper cannot prove its integrity if the app bundle is user-writable; builds are not notarized. The earlier Network Extension/SwiftUI prototype was removed from the tree (git history keeps it). Details: [docs/APPS.md](docs/APPS.md).

## License
MIT, see `LICENSE`.
