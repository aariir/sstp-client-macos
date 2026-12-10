# sstp-client-macos

SSTP VPN client for macOS.

## Build
```
scripts/make-app.sh [--sign [IDENTITY]] --install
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

## License
MIT, see `LICENSE`.
