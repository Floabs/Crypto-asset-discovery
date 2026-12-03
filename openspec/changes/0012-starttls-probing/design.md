## Context

`scan_runtime` iterates over listening sockets (`ss` or `/proc/net/tcp`) and calls `probe_ssh` then
`probe_tls` (`openssl s_client`). Services that need a plaintext upgrade fail both. OpenSSL's `s_client`
supports `-starttls smtp|imap|pop3|ldap|postgres|mysql` since 1.1.1, but its behaviour when the server does not
offer the upgrade differs per protocol and version ("Didn't find STARTTLS in server response, trying anyway"),
so it cannot tell "no TLS" from "not this protocol" reliably.

## Decisions

### D1 - Plaintext negotiation in Python, TLS details from openssl
A stdlib-socket exchange decides deterministically (a) whether the port speaks the protocol and (b) whether the
upgrade is offered. The TLS handshake then reuses the existing `s_client` path (`probe_tls(..., starttls=)`), so
STARTTLS services get exactly the same fields, certificate inventory and ML-KEM acceptance test as direct TLS
services. Cost: two connections per service. Reversible: the negotiation is a pure function over a socket.

### D2 - Fallback without openssl: Python `ssl`
`negotiate(..., upgrade=True)` performs the upgrade command and hands the socket to `ssl.SSLContext.wrap_socket`
(verification off: inventory, not trust). It yields version, suite and certificate; the negotiated group is not
exposed by `ssl` before Python 3.15 (used when present), so the key exchange stays empty and the finding says
the PQ-hybrid test was not possible ("openssl nicht installiert"). Also used when `s_client` fails, e.g.
OpenSSL 1.1.0 without `-starttls postgres`.

### D3 - Which ports
Well-known port first, then the listening process name. Implicit-TLS ports are excluded (they are direct TLS).
For process-only hints (non-standard port) the socket timeout is 2 s instead of 5 s, so a Dovecot or Postgres
listener on an unrelated port costs little. A port that does not speak the protocol falls back to the existing
SSH/TLS probes unchanged.

### D4 - Guarding client-first protocols
LDAP and PostgreSQL wait for the client. Before sending, the probe waits 0.3 s: a server that talks first (SSH,
SMTP) is not that protocol and receives nothing. PostgreSQL's answer is one byte; `S` alone is accepted only if
no further byte follows, so an `SSH-2.0` banner is never mistaken for "SSL supported".

### D5 - Bounded reads
At most 64 reply lines and 64 KiB per connection, 5 s per socket operation; any protocol error means
"not recognised", never an exception out of the scanner.

### D6 - Unencrypted service as its own priority reason
0009 marked config-level "TLS off" with status `broken`, which reuses the reason "klassisch gebrochenes
Verfahren in Verwendung" - misleading for a service without any crypto. The live finding instead carries
`unencrypted=True` and gets its own reasons: P1 on a reachable address (credentials and data in clear on the
network: worse than classical key exchange), P4 when only loopback is bound (traffic never leaves the host).
Each reason has a stable SARIF rule id.

### D7 - Server identification fix
`s_client -brief` prints `Server Temp Key: ECDH, prime256v1, 256 bits` for NIST curves. The old regex kept
`ECDH`; the parser now keeps the curve (`prime256v1` -> EC-P256) and maps `DH, 2048 bits` to `DH-2048`.
Found in the real-service smoke test (PostgreSQL 16 default `ssl_ecdh_curve`).

## External tools

| Tool | Use | Missing |
|---|---|---|
| `openssl` | `s_client -starttls` handshake, certificate, ML-KEM acceptance | Python `ssl` handshake (D2) |

## Risks

- A server that rate-limits or bans after a short unauthenticated connection (e.g. fail2ban on SMTP) sees one
  `EHLO`+`QUIT` per scan from 127.0.0.1; loopback is normally ignored by such tools.
- Pre-TLS banners can contain the host name; they go to `raw/`, like the existing `s_client` output.
