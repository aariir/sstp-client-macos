# Interop notes and debugging

> Diagnostic flags (`--hash`, `--hlak`, `--peap-cb`, `--peap-isk`, `--tls-keylog`, `--insecure`) require `--unsafe-diagnostics`. With it, logs may include key-derived material; never use on production accounts and do not share the logs.

## Debugging crypto-binding rejections
`sstp-cli ... --verbose` dumps the server's Crypto Binding Request (offered hash bitmask, nonce), the CALL_CONNECTED we send (no keys; MAC and cert hashes only) and any ABORT/NAK. If the server aborts with `attribute 3 status 0x4`, try in turn: `--hash sha1`, `--hash sha256`, `--hlak swapped`, `--hlak second` (alternative EAP MSK halves; default is MS-SSTP's first 32 bytes of the MSK).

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
