# quantum-risk-classification Specification

## Purpose

Turns raw algorithm names from any tool into one normalised algorithm with a quantum-risk status, and turns findings into migration priorities.

## Requirements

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

### Requirement: Assign status
Each algorithm SHALL receive exactly one status: broken (classically insecure), vulnerable (broken by Shor), legacy, hybrid (classical plus PQC), safe, or unknown.

#### Scenario: RSA-1024
- WHEN RSA-1024 is classified
- THEN its status is broken

#### Scenario: X25519
- WHEN X25519 is classified
- THEN its status is vulnerable

#### Scenario: Hybrid
- WHEN mlkem768x25519-sha256 is classified
- THEN its status is hybrid

### Requirement: NIST level and CNSA 2.0
Each algorithm SHALL carry its NIST PQC security level and whether it complies with CNSA 2.0 (AES-256, SHA-384/512, ML-KEM-1024, ML-DSA-87, LMS, XMSS). PQC schemes outside CNSA 2.0 (SLH-DSA, FN-DSA, HQC, BIKE, Classic McEliece, FrodoKEM, NTRU) SHALL be marked non-compliant.

#### Scenario: AES-128
- WHEN AES-128-GCM is classified
- THEN status is safe, NIST level 1 and CNSA 2.0 is false

#### Scenario: SLH-DSA
- WHEN SLH-DSA is classified
- THEN status is safe and CNSA 2.0 is false

#### Scenario: LMS
- WHEN LMS is classified
- THEN CNSA 2.0 is true

### Requirement: Recommend replacements
Each non-safe algorithm SHALL carry a migration recommendation naming the standardised replacement (ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, AES-256, SHA-384). Key-establishment recommendations SHALL prefer ML-KEM-1024 and name crypto-agility; signature recommendations SHALL prefer ML-DSA-87 and name SLH-DSA for long-lived signatures and LMS/XMSS for firmware.

#### Scenario: ECDSA
- WHEN ECDSA-P256 is classified
- THEN the recommendation names ML-DSA and SLH-DSA

#### Scenario: X25519
- WHEN X25519 is classified
- THEN the recommendation names ML-KEM-1024

### Requirement: Prioritise findings
Each finding SHALL receive a priority P1 to P4 or OK with a stated reason; P1 covers broken crypto in active use, world-readable private keys, non-PQ key exchange on reachable services and services that offer no encryption on a reachable address; trust anchors and test material are at most P4. An expired certificate with a broken algorithm that is attributed to no service SHALL be P3.

#### Scenario: Reachable TLS
- GIVEN a reachable TLS service offering only X25519
- WHEN findings are prioritised
- THEN it is P1 with a harvest-now-decrypt-later reason

#### Scenario: Root CA
- GIVEN a SHA-1-signed root in the CA store
- WHEN findings are prioritised
- THEN it is P4

#### Scenario: Expired demo certificate
- GIVEN an RSA-1024 certificate that expired in 2006 and that no configuration references
- WHEN findings are prioritised
- THEN it is P3 with the advice to remove it

### Requirement: Mathematical basis
Each classified algorithm SHALL carry its mathematical basis: lattice-module, lattice-ntru, lattice-unstructured, hash, code, classical or symmetric.

#### Scenario: RSA basis
- WHEN RSA-2048 is classified
- THEN its basis is classical

#### Scenario: XMSS basis
- WHEN XMSS is classified
- THEN its basis is hash

### Requirement: Lattice advisory
Structured-lattice schemes and hybrids built on them SHALL carry a dated advisory naming the 2026-11 module-lattice quantum results, the highest level and crypto-agility; hash-based signatures SHALL carry an advisory marking them unaffected and preferred for long-lived signatures. The advisory SHALL NOT change the status.

#### Scenario: ML-KEM-768
- WHEN ML-KEM-768 is classified
- THEN its status is safe, its basis is lattice-module and its advisory mentions the lattice results

#### Scenario: SLH-DSA
- WHEN slh-dsa-sha2-128s is classified
- THEN its basis is hash and its advisory recommends it for long-lived signatures

#### Scenario: Hybrid
- WHEN mlkem768x25519-sha256 is classified
- THEN its status is hybrid and its basis is lattice-module

### Requirement: Lattice margin priorities
Findings that use a pure structured-lattice scheme below NIST level 5, and certificates in a CA store or valid beyond 2035 whose signature is a structured-lattice scheme, SHALL receive at least priority P4 with a reason naming the lattice margin. These rules SHALL NOT raise any finding above P4.

#### Scenario: ML-KEM-768 configured
- GIVEN a configuration that uses only ML-KEM-768 and AES-256-GCM
- WHEN findings are prioritised
- THEN it is P4 with the lattice-level reason

#### Scenario: ML-KEM-1024 configured
- GIVEN a configuration that uses ML-KEM-1024, AES-256-GCM and SHA-384
- WHEN findings are prioritised
- THEN it is OK

#### Scenario: Long-lived ML-DSA root
- GIVEN a certificate signed with ML-DSA-87 valid until 2045
- WHEN findings are prioritised
- THEN it is P4 recommending a hash-based alternative or cross-family hybrid

### Requirement: Password storage schemes
The classifier SHALL classify password storage schemes in brace notation as used by OpenLDAP and Dovecot: {CLEARTEXT} and {PLAIN} as broken cleartext storage; {SHA}, {SSHA}, {MD5} and {SMD5} as broken (single fast hash); {SHA256}, {SSHA256}, {SHA512}, {SSHA512} and their 384-bit forms as legacy; BLF-CRYPT as bcrypt (safe). Crypt-style schemes ({SHA512-CRYPT}, {ARGON2ID}, {PBKDF2}) SHALL keep their existing classification, and hash names without braces SHALL keep their digest meaning.

#### Scenario: Salted SHA-1
- WHEN {SSHA} is classified
- THEN the status is broken

#### Scenario: Fast SHA-2 password hash
- WHEN {SSHA512} is classified
- THEN the status is legacy

#### Scenario: Digest name unchanged
- WHEN SHA256 is classified
- THEN the status is safe

### Requirement: Priority of unencrypted services
A live-probed service that speaks its protocol but offers no TLS upgrade SHALL be prioritised P1 when it listens on a reachable address and P4 when it listens on loopback only, each with a reason that names the missing encryption.

#### Scenario: Reachable LDAP without TLS
- GIVEN slapd on 0.0.0.0:389 without StartTLS
- WHEN findings are prioritised
- THEN the LDAP service entry is P1 with the reason "unencrypted service on a reachable address"

#### Scenario: Local database without TLS
- GIVEN MariaDB on 127.0.0.1:3306 without TLS
- WHEN findings are prioritised
- THEN the entry is P4 with the reason "unencrypted service, reachable only locally"

#### Scenario: SARIF rule
- GIVEN an unencrypted service on a reachable address
- WHEN findings.sarif is written
- THEN its result has rule id `pqc/unencrypted-service-exposed`
