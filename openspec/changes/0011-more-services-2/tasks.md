# Tasks

## 1. Classification

- [x] 1.1 Password storage schemes in `{SCHEME}` notation (cleartext, fast SHA-1/MD5 broken, fast SHA-2 legacy, BLF-CRYPT) with unit tests

## 2. Scanners (`pqcinv/scanners/appservices.py`)

- [x] 2.1 Dovecot 2.3/2.4 with includes, auth mechanisms, password scheme; remove the old block from `scan_tls_configs`
- [x] 2.2 Exim with macro/ifdef preprocessor, `exim -bP`/`-bV` live, authenticators
- [x] 2.3 OpenLDAP slapd (cn=config LDIF, slapd.conf) and client ldap.conf; rootpw scheme only
- [x] 2.4 Redis/Valkey with include and ACL users; redaction of passwords and ACL hashes
- [x] 2.5 MongoDB YAML (tls/ssl mode, bind, mechanisms, authorization)
- [x] 2.6 Unit tests per service incl. secret-leak checks and CBOM schema validation
- [x] 2.7 Review gate: 12 findings fixed (Exim secrets + client authenticators + list syntax + auth_advertise_hosts, Dovecot ssl=required/quotes/.conf.ext/doveconf redaction, Redis protected-mode + cleartext verdict, MongoDB flow style + sockets, ldap.conf BINDPW) with regression tests

## 3. Output and distro tests

- [x] 3.1 English catalogue entries for every new text (test_i18n coverage)
- [x] 3.2 Distro E2E fixtures (`service-fixtures.sh`) and assertions (`check_scan.py`) incl. fixture secrets in the leak check
- [ ] 3.3 CI green on the pull request (lint, unit 3.8-3.14, distro matrix)

## 4. Roadmap

- [ ] 4.1 Update the ROADMAP.md row for 0011 (status + evidence)
