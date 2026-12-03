## MODIFIED Requirements

### Requirement: Normalise algorithm names
The classifier SHALL map OpenSSL, OpenSSH, IANA/TLS, GnuTLS, GnuPG, kernel, DNSSEC and database password-authentication names to one normalised algorithm with primitive, parameter size and family, and SHALL decompose TLS cipher suites into their components.

#### Scenario: Suite
- WHEN ECDHE-RSA-AES128-GCM-SHA256 is classified
- THEN it yields ECDH, RSA, AES-128-GCM and SHA-256

#### Scenario: Database password authentication
- WHEN scram-sha-256, mysql_native_password and caching_sha2_password are classified
- THEN they yield SCRAM-SHA-256 (safe), MySQL-native-password (SHA-1, broken) and caching_sha2_password (safe)

#### Scenario: DNSSEC mnemonics
- WHEN RSASHA1-NSEC3-SHA1, ECDSAP384SHA384 and ED25519 are classified
- THEN they yield an RSA SHA-1 signature (broken), ECDSA-P384 (vulnerable) and Ed25519 (vulnerable)

#### Scenario: secretbox
- WHEN secretbox is classified
- THEN it yields XSalsa20-Poly1305 (safe)
