# Tasks

## 1. Negotiation

- [x] 1.1 `scanners/starttls.py`: candidates (port, process, implicit-TLS exclusion), bounded reader, SMTP, IMAP, POP3, LDAP (BER), PostgreSQL, MySQL - unit tests with scripted fake servers in `tests/unit/test_starttls.py`
- [x] 1.2 Python `ssl` handshake after upgrade - unit test against a fake STARTTLS SMTP server with a throwaway certificate

## 2. Runtime wiring

- [x] 2.1 `probe_tls(..., starttls=)`, shared TLS-asset helper, `probe_starttls` before SSH/TLS, raw transcripts, commands.log lines - unit tests (openssl path, fallback, handshake failure, fall-through, ordering, `--no-probe`)
- [x] 2.2 `s_client` key-line parser keeps the curve / DH size - unit test

## 3. Classification and output

- [x] 3.1 Priority reasons for unencrypted services + SARIF rules - unit tests
- [x] 3.2 i18n entries (`tests/unit/test_i18n.py`)

## 4. Verification

- [x] 4.0 Distro E2E: `tests/distro/fake_starttls.py` started before the root scan; `check_scan.py` asserts the STARTTLS SMTP entry (key exchange, suite, plaintext-login flag, certificate) and the P4 plaintext POP3 entry

- [x] 4.1 Real scan `-m runtime` with Postfix, Dovecot (IMAP/POP3 + 993/995), slapd without TLS, PostgreSQL 16 and MariaDB 10.11 without TLS
- [x] 4.2 Independent review gates (correctness, security/invariants, spec compliance): 32 findings, all real ones fixed with regression tests (see PR)
- [x] 4.3 Full unit suite, `tests/lint.sh`, `openspec validate --strict`

## 5. Docs and roadmap

- [x] 5.1 README: runtime probing covers STARTTLS
- [x] 5.2 Update the ROADMAP.md row of 0012 (status + evidence)
