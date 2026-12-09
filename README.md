# sstp-client-macos

SSTP VPN client for macOS 26+, including EAP/MFA.
The whole stack (TLS transport, SSTP, PPP, EAP, MS-CHAPv2) is userspace Swift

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
- Limitations: IPv4 only; no EAP-TLS/IPv6CP
- PEAP uses an in-house TLS 1.2 client (RSA key exchange + AES-CBC only, fails with a clear error otherwise)
- Not in System Settings > VPN, admin elevation needed per connect.

## License
MIT, see `LICENSE`.
