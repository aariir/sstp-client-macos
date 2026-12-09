# Security

## Reporting
Please report vulnerabilities privately via GitHub Security Advisories ("Report a vulnerability" on the repository's Security tab), not public issues. Include version (`sstp-cli --version`), macOS version and reproduction steps. Never include passwords, logs from `--unsafe-diagnostics`, or server addresses you consider sensitive.

## Status
0.2.0 is a pre-release that has **not had an external security review**. Treat it accordingly.

## Hardening in place
- **TLS**: system trust (`SecTrust`) with hostname check, TLS >= 1.2, no silent fallback; optional leaf SHA-256 pin. The connection runs as the normal user so login-keychain CAs work.
- **Secrets**: no `-p` flag; password via prompt, `--password-stdin`, `$SSTP_PASSWORD` (cleared after reading) or the login Keychain (app). Logs never contain passwords or usernames; key fingerprints, MACs, nonces and TLV bodies are redacted unless `--unsafe-diagnostics` is given.
- **Unsafe options** (`--insecure`, `--tls-keylog`, `--hash`, `--hlak`, `--peap-cb`, `--peap-isk`) are CLI-only, need `--unsafe-diagnostics` and print a warning. The menu app never sets them.
- **Privileged helper**: only creates a utun and applies validated routes/DNS via a strict line protocol (CIDR/IP validated, no shell interpolation; paths quoted for both shell and AppleScript). Private 0700 socket directory, socket owner and LOCAL_PEERCRED checked on both ends, helper copy hashed and run from a root-owned `/var/run` directory, only its own routes/DNS removed, cleanup on socket close/SIGTERM/SIGHUP.
- **Crash recovery**: root helper writes `/var/run/sstp-client.<pid>.state` (0600); `sstp-cli --cleanup` removes stale routes/DNS after validating them.
- **Parsers**: SSTP frames, PPP, EAP/PEAP, TLS records and helper commands are bounds-checked; deterministic fuzz tests run in `sstp-tests`; TLS handshake messages are size-capped.

## Remaining risks
- Unsigned helper integrity: same-user malware able to modify a user-writable app bundle can swap the helper before you approve elevation (the SHA-256 check is computed from the same bundle). Install the app root-owned in `/Applications`, or sign/notarize with Developer ID. A small TOCTOU window exists between validation, hash and copy.
- The in-house TLS 1.2 client (PEAP only) is RSA key exchange + AES-CBC only, has had little review and no constant-time guarantees beyond the platform primitives; it validates the chain but not the PEAP server name.
- Library-level unsafe knobs (`.insecure` trust policy etc.) exist in `SSTPKit` and are gated only in the CLI.
- Only one real server/EAP configuration has been tested; the app's elevation/keychain flows are untested on a live system; IPv4 only (IPv6 traffic is not tunnelled and may bypass a "default route" tunnel).
- Fuzz tests are deterministic and small, not coverage-guided.
