# Menu bar app details

## Menu bar app (no Network Extension)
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

The earlier SwiftUI + Network Extension (`App/`, XcodeGen) prototype was never built or tested and has been **removed from the tree**; it remains in git history (commits before 0.2.0). Shipping it would need a paid Apple Developer NE entitlement.

## Distribution
- Local build: `scripts/make-app.sh` (unsigned/ad-hoc; no quarantine flag since you built it).
- Public distribution: `scripts/make-app.sh --sign "Developer ID Application: Your Name (TEAMID)"` (hardened runtime, no entitlements needed), then `ditto -c -k --keepParent "dist/SSTP Client.app" app.zip`, `xcrun notarytool submit app.zip --wait --keychain-profile <profile>`, `xcrun stapler staple "dist/SSTP Client.app"`. Without notarization Gatekeeper blocks downloaded copies (right-click > Open, or `xattr -cr`). Not yet done for any release.
