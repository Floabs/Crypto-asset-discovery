## Why

The runtime probe tries an SSH and then a direct TLS handshake on every listening port. Mail, directory and
database servers do not speak TLS first: SMTP, IMAP and POP3 upgrade with STARTTLS/STLS, LDAP with the StartTLS
extended operation, PostgreSQL with an SSLRequest and MySQL/MariaDB with the CLIENT_SSL handshake flag. Their
direct handshake fails, so the inventory never shows what these services really negotiate, although they carry
the most long-lived data (mail archives, directory credentials, database traffic) and are prime
harvest-now-decrypt-later targets. Change 0009 reads their configuration files; it cannot see the effective key
exchange chosen by the linked OpenSSL, nor whether TLS is offered at all. ROADMAP row 0012 (from 0009's out of
scope).

## What Changes

- New module `pqcinv/scanners/starttls.py` (stdlib sockets only): per protocol a short plaintext exchange that
  proves the protocol and reads whether the upgrade is offered (SMTP `EHLO`, IMAP `CAPABILITY`, POP3 `CAPA`,
  LDAP StartTLS extended request, PostgreSQL `SSLRequest`, MySQL greeting capability flags). No login, no
  credentials, polite `QUIT`/`LOGOUT`.
- `scanners/runtime.py`: before the SSH/TLS probes, ports that are well-known for these protocols (25, 587,
  2525, 143, 110, 389, 5432, 3306) or whose listening process is a known server (Postfix `master`, Exim,
  Sendmail, OpenSMTPD, Dovecot, Cyrus, slapd, postgres, mysqld, mariadbd) get the STARTTLS probe. Implicit-TLS
  ports (465, 636, 993, 995) are left to the direct TLS probe.
  - upgrade offered: TLS handshake with `openssl s_client -starttls <proto>`, parsed like a direct TLS service
    (version, suite, group, signature, certificate, X25519MLKEM768 acceptance test). Without openssl, or when
    it cannot do the protocol, Python's `ssl` module performs the handshake after the plaintext upgrade
    (version, suite, certificate; PQ-hybrid test reported as not possible).
  - upgrade not offered: a protocol finding "offers no STARTTLS: connections and credentials unencrypted".
  - password login offered before TLS (SMTP AUTH PLAIN/LOGIN, IMAP without LOGINDISABLED, POP3 USER/SASL
    PLAIN) is flagged on the TLS finding.
  - a recognised STARTTLS port is not also probed with SSH, so mail logs no longer receive an SSH banner.
- `runtime.py`: the key-exchange parser of `s_client -brief` keeps the curve of `ECDH, prime256v1, 256 bits`
  (before: the generic `ECDH`) and maps `DH, 2048 bits` to `DH-2048`; this also improves direct TLS probes.
- `output.prioritize`: unencrypted service on a reachable address P1, loopback-only P4, each with its own
  reason; two new SARIF rules (`pqc/unencrypted-service-exposed`, `pqc/unencrypted-service-local`).
- i18n entries for every new German text.

## Capabilities

### Modified Capabilities
- `runtime-crypto-probing`: STARTTLS probing first on candidate ports, Python handshake fallback, plaintext-service finding.
- `quantum-risk-classification`: P1/P4 priority of unencrypted services (SARIF rules follow the existing rule-per-reason requirement).

## Impact

- Code: `pqcinv/scanners/starttls.py` (new), `pqcinv/scanners/runtime.py`, `pqcinv/output.py`,
  `pqcinv/sarif.py`, `pqcinv/i18n.py`; tests `tests/unit/test_starttls.py`; distro E2E: `tests/distro/fake_starttls.py` (fake STARTTLS SMTP + plaintext POP3 on loopback during the root scan) with assertions in `check_scan.py`.
- Distributions: all. Only Python sockets and the already optional `openssl` binary are used; the protocol
  hints are port numbers and upstream process names that are the same on every family.
- Invariants:
  (1) read-only: only greetings, capability queries and upgrade requests are sent; no login, no command that
  changes server state. The server may log a short connection, exactly as for the existing TLS probe.
  (2) no secrets: no credentials are sent or stored; raw transcripts hold server greetings and capability
  lines only.
  (3) offline: connections go only to addresses of the scanned host (same host selection as the existing
  probe); `--no-probe` still opens no connection (unit test). Each command and Python probe is in
  `commands.log`.
  (4) `openssl` stays optional: Python `ssl` fallback; no new dependency.
  (5) output stays valid: existing asset kind `protocol` with additional `extra` properties (`starttls`, `server`, `plaintext_login_before_tls`, `unencrypted`, `handshake`); CBOM validated.
  (6) distribution-neutral: no distribution-specific code path.

## Out of scope

- XMPP, NNTP, FTP, Sieve, LMTP and IRC STARTTLS (no ROADMAP demand; `candidates()` makes them a small follow-up).
- Probing other hosts, or ports of this host that `ss` / `/proc/net/tcp` do not list.
- Authenticating to services (per-user TLS requirements, `require_secure_transport` enforcement).
- PQ-hybrid acceptance test in the Python fallback (Python's `ssl` cannot select groups before 3.15).
