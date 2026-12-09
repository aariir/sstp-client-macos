> Historical plan. The Network Extension/SwiftUI items (4-ish "App + Network Extension") were dropped; see README and CHANGELOG.

# MVP plan

Goal: an open-source (MIT) SSTP VPN client for macOS 26+ that needs **no pppd**,
supports MS-CHAPv2 and EAP (PEAP/MSCHAPv2 + OTP/GTC prompt hook) so MFA-protected
Windows RRAS/NPS servers work.

## Architecture

```
SwiftUI menu bar app ──(NETunnelProviderManager)──> PacketTunnel extension
                                                         │
                                                      SSTPKit (Swift package, pure userspace)
   NWConnection(TLS) ─ HTTP SSTP_DUPLEX_POST ─ SSTP control/data ─ PPP (LCP, CHAP/EAP, IPCP)
```

`SSTPKit` is UI-free and testable; the extension and the `sstp-cli` harness are thin shells over it.

## Steps

1. **Crypto**: MD4, NT hash, MS-CHAPv2 (RFC 2759), MPPE keys (RFC 3079) — RFC test vectors.
2. **SSTP**: packet codec, control messages, crypto binding (MS-SSTP HLAK/CMK, SHA1/SHA256), echo keepalive.
3. **PPP**: framing, generic option negotiator, LCP, IPCP, CHAP(MS-CHAPv2), protocol-reject.
4. **EAP**: RFC 3748 engine with pluggable `EAPMethod`s: MSCHAPv2, GTC/OTP (prompt hook),
   PEAPv0 (own minimal TLS 1.2 client so the TLS keying material needed for the MSK is available).
5. **Transport**: HTTP handshake over Network.framework TLS, certificate validation (system trust / pin / custom roots), cert hash for crypto binding.
6. **Connection**: glue, state machine, reconnect/backoff in the consumer, IP packet in/out.
7. **CLI harness** (`sstp-cli`) to test against a real server.
8. **App + Network Extension**: packet tunnel provider, DNS/routes via `NEPacketTunnelNetworkSettings`, Keychain credentials, minimal menu bar UI, XcodeGen project.
9. **Docs**: README (build, signing/entitlements, MDM), honest list of what is unverified.

## Out of scope for MVP / known gaps

EAP-TLS, PEAP cryptobinding TLV, ECDHE/GCM in the PEAP TLS stack, IPv6CP, CCP/MPPE encryption
(SSTP is already TLS-protected), password change, proxy support, split-tunnel UI.
