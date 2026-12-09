# sstp-client-macos

An open-source (MIT) SSTP VPN client for macOS 26+ aimed at Windows RRAS/NPS servers, including EAP/MFA.
It implements PPP, MS-CHAPv2, EAP/PEAP and SSTP crypto binding **entirely in Swift userspace**: no `pppd`,
no GPL code (the GPL `sstp-client` was used only as a behavioural reference; none of its code is copied).

> **Status: MVP, not yet tested against a real Windows SSTP server.** See "Verified / unverified".

## Layout
- `Sources/SSTPKit` – protocol core: `SSTP/` (HTTP upgrade, codec, state machine, crypto binding), `PPP/` (LCP, CHAP, IPCP, session), `EAP/` (dispatcher, EAP-MSCHAPv2, EAP-GTC/OTP, PEAPv0), `TLS/` (minimal TLS 1.2 client for PEAP, trust policy), `Crypto/` (MD4, MS-CHAPv2, MPPE keys).
- `Sources/sstp-cli` – command-line harness to test against a real server.
- `Sources/sstp-tests` – unit tests (custom runner; XCTest is not required).
- `App/` – SwiftUI menu bar app + `NEPacketTunnelProvider` extension, described by an XcodeGen `project.yml`.
- `docs/PLAN.md` – the MVP plan.

## Build and test
```
swift build
swift run sstp-tests        # protocol unit tests
swift run sstp-cli vpn.example.com -u alice --auth eap     # prompts for password, OTP via stdin
```
CLI flags: `--port`, `--auth eap|mschapv2|any`, `--pin <sha256 of leaf cert, hex>`, `--insecure` (testing only). Without root it negotiates and prints the IP configuration only; see "CLI data path" below.

### CLI data path (utun, routes, DNS)
Run it as **your normal user, without sudo**:
```
swift build
.build/debug/sstp-cli vpn.example.com -u alice --auth eap --verbose \
  --routes 10.0.0.0/8,192.168.10.0/24 --dns 10.0.0.53 --dns-domain corp.example
# or route everything (a host route to the server via the old gateway is added automatically):
.build/debug/sstp-cli vpn.example.com -u alice --auth eap --default-route
```
**Privilege split.** TLS, SSTP, PPP and authentication run as you, so server-certificate validation uses your login keychain trust (an enterprise CA trusted only there works; no pinning or System-keychain changes needed). Only the network setup runs as root: the CLI starts `sudo <itself> --helper` (you get one sudo prompt, before connecting). The helper creates the `utunN` interface and hands the descriptor back over a unix socket (SCM_RIGHTS); packets are pumped by the unprivileged process. The helper accepts only a tiny validated line protocol (`UTUN`, `ADDR`, `ROUTE <ipv4/cidr 1-32>`, `HOSTROUTE <ipv4>`, `DEFAULT`, `DNS <ipv4s> <domains>`, `QUIT`; see `HelperProtocol.swift`, unit-tested), runs only `ifconfig`/`route`/`scutil` with fixed argument shapes, removes only what it added, and cleans up on `QUIT`, socket close (parent exit/kill) or SIGTERM/SIGHUP. It never runs anything the parent sends as a free-form command.

Details: DNS goes through `scutil` (`State:/Network/Service/sstp-cli-<helper pid>/DNS`; `--dns` overrides server-provided DNS, `--dns-domain` makes it split-DNS, `--no-dns` skips it); TCP MSS is clamped to MTU-40 (`--mtu`, default 1400). `--no-tun` skips all of this. `--no-helper` disables the helper; then tunnel setup works only if the whole process runs as root (`sudo .build/debug/sstp-cli ...`, not `sudo swift run`), which uses the **system** trust store and prints a hint when `SUDO_USER` is set. If the helper is somehow killed with SIGKILL, a `--default-route` server host route may remain (`sudo route -n delete -host <server-ip>`). The helper/utun/route/scutil path is **untested against a live system in this repo's development environment** (the SCM_RIGHTS descriptor passing and the command validation are unit/smoke tested).

## Menu bar app without Network Extension (recommended for unsigned/local builds)
A small AppKit menu bar app that needs **no Apple Developer account, no entitlements and no Xcode**: it wraps the same engine and the same privileged-helper mechanism as the CLI.
```
scripts/make-app.sh            # swift build -c release + assemble dist/SSTP Client.app  (--debug, --sign for ad-hoc codesign, --out DIR)
open "dist/SSTP Client.app"    # a lock icon appears in the menu bar
```
Locally built apps carry no quarantine flag. If you copy the bundle from another Mac/download: `xattr -cr "SSTP Client.app"`, then right-click > Open the first time. Copy it to `/Applications` if you like.

Use: menu bar icon > **Profiles…** (name, server, port, username, password, authentication, split routes or "route all traffic", DNS servers/domains, MTU, auto-reconnect, optional certificate pin) > **Connect: <profile>**. macOS shows its administrator password / Touch ID dialog once per connect for the helper. MFA/OTP/push prompts from the server appear as a native dialog (push: "Approve the push notification" with Continue/Cancel). **Show Log…** is a live log; **Copy Diagnostics** puts a log with host names/user names removed (and no secrets) on the clipboard.

- Profiles: JSON in `~/Library/Application Support/SSTPClient/profiles.json` (mode 0600, no secrets). Passwords: your login keychain (generic password, service `org.sstp-client.profile-password`; because the app is unsigned/ad-hoc signed, macOS may ask to allow keychain access again after you rebuild it).
- The connection (TLS/PPP/EAP) runs as you, so certificates trusted in your login keychain work.
- Auto-reconnect (exponential backoff 2s..60s) applies only after an *established* tunnel dropped, with at most 5 failed retries; a first attempt that never connected (wrong password, rejected certificate...) is reported, not retried, to avoid lockouts and repeated MFA pushes. The helper stays up across reconnects and is stopped on Disconnect/Quit.

**Trust and security model (honest version).** Only the privileged part runs as root: `sstp-helper` (a copy of the `sstp-cli` binary in `Contents/Resources`, run as `--helper-connect <socket> <uid>`), which understands only the validated line protocol (create utun, address, CIDR routes, host route, default route, DNS, reset, quit; unit-tested) and removes what it added when the socket closes, the app dies, or on SIGTERM. Elevation: first `sudo -n` (works only if you installed the optional sudoers drop-in below), otherwise `osascript ... with administrator privileges`. The app listens on a private unix socket (0700 directory in `$TMPDIR`, mode 0600); the helper refuses a socket not owned by the app user and the app refuses a peer that is not root (LOCAL_PEERCRED). Before elevation the app checks the helper path (regular file, no symlink, owned by you or root, not group/world-writable) and, via osascript, root copies it to a root-owned private directory in `/var/run`, verifies its SHA-256 against the value computed by the app, and runs that copy. **Limitation:** an unsigned app cannot prove the helper is the one you built. Anything running as *your* user that can modify the app bundle could replace the helper before you approve the next elevation. Mitigation: install the app root-owned (`sudo cp -R "dist/SSTP Client.app" /Applications/ && sudo chown -R root:wheel "/Applications/SSTP Client.app"`), so user-level malware cannot modify it; the app then shows no ownership warning. Anyone who can run commands as you can also already do what the helper allows (add routes/DNS) once you authorise it.

Optional passwordless helper (not installed automatically): review `scripts/sstp-helper.sudoers.example`, edit the user name and path, and install it with the `visudo -cf` commands in that file. Only do this with a root-owned app copy as above, otherwise it hands root to anything that can replace the helper.

Limitations: it does not appear in System Settings > VPN (that needs a signed Network Extension), requires administrator elevation on each connect unless the sudoers drop-in is used, IPv4 only, and **the helper elevation, utun/routes/DNS from the app, the AppKit UI flows (dialogs, editor) and keychain behaviour have not been exercised on a live system by the author** (it builds, unit tests pass, and the app process launches; the CLI uses the same helper protocol and was confirmed working by the user). The first things to try if something fails: Show Log…, then Copy Diagnostics.

## App + Network Extension (requires Xcode and a paid Apple Developer account)
1. Install Xcode 26 and `brew install xcodegen`.
2. Edit bundle ids/team in `App/project.yml` (and `Keys.providerBundleID` in `App/Shared/Shared.swift`).
3. `cd App && xcodegen && open SSTPClient.xcodeproj`, set your signing team.
4. The **Network Extension (packet-tunnel-provider) entitlement needs an Apple Developer Program account**; enable the capability on both App IDs (app and extension) and add a shared Keychain access group.
5. Build and run; click **Connect** in the menu bar window. The app installs a VPN profile (visible in System Settings > VPN) and approval is requested on first use.
6. Settings (server, user, auth, split routes or full tunnel, DNS servers/domains, skip-cert-validation) are in the menu bar window; the password is stored in the Keychain access group `$(AppIdentifierPrefix)org.example.sstpclient` (change it together with the entitlements in `project.yml`) and the profile holds a persistent reference to it.
7. EAP/MFA prompts (EAP-GTC/OTP style) from the extension appear in the menu bar window while connecting (the app polls the extension with `sendProviderMessage`; unanswered prompts time out after 120 s). **Keep the app running while connecting.** The *Log* button shows the extension's recent diagnostic lines.

Status: the extension and shared code typecheck with `swiftc` against the macOS SDK, but this environment has no Xcode, so the Xcode project, signing, the SwiftUI app (macro plugin unavailable here) and the whole app/extension flow are **unbuilt and untested**. Bare EAP-MSCHAPv2 and PEAP are the same code as the CLI.

Distribution outside the App Store: Developer ID signing + notarisation; the entitlement value is `packet-tunnel-provider` (the non-`-systemextension` variant is for App Store/iOS-style app extensions).

## MDM deployment notes
- Ship the signed app via your MDM (pkg or managed app). Pre-approve the VPN configuration with a Custom VPN payload (`com.apple.vpn.managed`, `VPNType = VPN`, `VPNSubType` = extension bundle id, `ProviderBundleIdentifier`, `ProviderType = packet-tunnel`, `VPN.RemoteAddress`, `VendorConfig` mirroring `providerConfiguration`: `username`, `insecure`) to avoid the user prompt. The current app reads settings from its own saved configuration; adapting to MDM-provided `VendorConfig` is a small change in `PacketTunnelProvider.startTunnel`.
- Distribute the CA certificate via a certificate payload so system trust validates the server; leaf pinning via `--pin` exists in the library (`ServerTrustPolicy.pinned`).

## Verified / unverified
Verified locally (`swift run sstp-tests`, 20 tests):
- RFC 2759 MS-CHAPv2 vectors, RFC 3079 key derivation, TLS 1.2 PRF vector.
- TLS client interoperates with `openssl s_server` for four RSA/AES-CBC cipher suites; key export matches OpenSSL's keylog; PEAP outer handshake with EAP fragmentation.
- SSTP codec, state machine, crypto binding layout, PPP LCP/IPCP/CHAP negotiation against a simulated peer.

**Not verified:**
- Anything against a real Windows RRAS/NPS server (HTTP upgrade, certificate-hash binding, HLAK derivation for EAP, PPP quirks).
- The EAP method your MFA server uses. Implemented: PEAP (type 25) with inner MSCHAPv2 and EAP-GTC (OTP prompt hook via `ChallengeHandler`). Not implemented: EAP-TLS, EAP-TTLS, vendor/RADIUS-challenge flows. Methods are pluggable via `EAPMethodFactory`.
- The app and extension: **no Xcode was available when this was written; they have only been partially type-checked** and have never been built or run.

Known limitations:
- The built-in TLS client (used only inside PEAP) supports TLS 1.2 RSA key exchange with AES-CBC. A server that only offers ECDHE/GCM will fail the PEAP handshake. It also does not verify the server signature/cert for the PEAP inner TLS beyond the configured trust policy.
- PEAP cryptobinding TLV is not implemented; NPS configured to *require* it will reject.
- No IPv6CP/IPv6 routing; CCP is rejected. Only IPv4 full-tunnel; no split tunnel config UI.
- The extension cannot prompt for an OTP: GTC challenges currently get an empty answer there. Next step is an app↔extension channel (`sendProviderMessage`) to prompt in the menu bar UI.
- Reconnect is simple exponential backoff (5 tries).

## Debugging crypto-binding rejections
`sstp-cli ... --verbose` dumps the server's Crypto Binding Request (offered hash bitmask, nonce), the CALL_CONNECTED we send (no keys; MAC and cert hashes only) and any ABORT/NAK. If the server aborts with `attribute 3 status 0x4`, try in turn: `--hash sha1`, `--hash sha256`, `--hlak swapped`, `--hlak second` (alternative EAP MSK halves; default is MS-SSTP's first 32 bytes of the MSK).

## Next steps for testing against your server
1. `swift run sstp-cli <server> -u <user> --auth eap` (add `--insecure` first if trust fails, then fix trust). Share the `[log]` output and failure message.
2. If auth fails, note the EAP type the server requests (logged in the failure text) to decide which method to add.
3. Build the app in Xcode and verify routing/DNS.

## License
MIT, see `LICENSE`.

## Interop notes (SSTP crypto binding with EAP/PEAP)

Verified against MS-SSTP and MS-PEAP (spec text, not a live server):

- Call Connected is 112 bytes; the Compound MAC is HMAC over the whole packet with the MAC and padding zeroed.
  CMK = first 32 (SHA256) / 20 (SHA1) bytes of PRF+(HLAK, "SSTP inner method derived CMK") with a 16-bit LE length in the PRF+ input.
- HLAK for non-EAP-TLS EAP is the first 32 bytes of the EAP MSK (zero-padded if shorter).
- With PEAP, if the server sends a Cryptobinding TLV (type 12) the MSK is **not** the plain TLS PRF output. It is the Compound Session Key
  derived from the tunnel key plus the inner MSCHAPv2 keys (MS-PEAP 3.1.5.7). Before this change the client ignored that TLV and used the
  TLS-PRF key, which would make the server compute a different HLAK and reject with attribute 3 / status 4. The client now answers the TLV and
  uses CSK[0:64] as the MSK.

Experiment order (`swift run sstp-cli <server> -u <user> --auth eap --verbose`; watch for `[eap] PEAP cryptobinding request: server MAC VALID/MISMATCH`):

1. Default run. If the log says MAC VALID, the PEAP key derivation matches the server.
2. If MISMATCH: `--peap-isk recvsend`.
3. If no cryptobinding request is logged: the TLS-PRF key is used; try `--hlak swapped` / `--hlak second`.
4. `--peap-cb off` restores the old behaviour; `--hash sha256|sha1` forces the hash.

Unverified: sstp-client's handling of EAP keys was not read; PEAP cryptobinding was implemented from the MS-PEAP text with self-consistency tests only.

### Full-trace diagnostics (`--verbose`)

`--verbose` now logs, without secrets: the LCP-negotiated auth protocol, every EAP Request/Response (code, id, type), PEAP version,
TLS suite and session-id length for the PEAP tunnel, each inner EAP packet, whether the Result/Cryptobinding TLVs were present, the MSK
source (`tls-prf` or `peap-csk`) plus a 4-byte SHA256 fingerprint of the key, and when CALL_CONNECTED is sent relative to PPP auth/IPCP.
The client never offers a TLS session id, so server-side session resumption / PEAP fast reconnect cannot occur.
`--tls-keylog <file>` writes an NSS key-log line (contains the TLS master secret: use only on a test account and delete afterwards) so
the `client EAP encryption` PRF output can be compared with OpenSSL.

### Bare EAP-MSCHAPv2 (no PEAP) key order

Some servers run EAP-MSCHAPv2 directly over PPP-EAP. The MSK is the peer's MasterSendKey | MasterReceiveKey | 32 zero bytes (matching
hostapd's server-side MasterReceiveKey | MasterSendKey, and the plain MS-CHAPv2 HLAK); HLAK is its first 32 bytes. Earlier builds had the two
16-byte halves reversed. If it still fails, try `--hlak swap16` (halves exchanged). `--hlak swapped`/`second` only make sense for PEAP's 64-byte key.
