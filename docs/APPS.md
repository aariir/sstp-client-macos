# Network Extension app, MDM and menu bar app details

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

