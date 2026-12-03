# quantum-risk-classification Specification

## Purpose

Turns raw algorithm names from any tool into one normalised algorithm with a quantum-risk status, and turns findings into migration priorities.

## Requirements

### Requirement: Normalise algorithm names
The classifier SHALL map OpenSSL, OpenSSH, IANA/TLS, GnuTLS, GnuPG and kernel names to one normalised algorithm with primitive, parameter size and family, and SHALL decompose TLS cipher suites into their components.

#### Scenario: Suite
- WHEN ECDHE-RSA-AES128-GCM-SHA256 is classified
- THEN it yields ECDH, RSA, AES-128-GCM and SHA-256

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
Each algorithm SHALL carry its NIST PQC security level and whether it complies with CNSA 2.0 (AES-256, SHA-384/512, ML-KEM-1024, ML-DSA-87).

#### Scenario: AES-128
- WHEN AES-128-GCM is classified
- THEN status is safe, NIST level 1 and CNSA 2.0 is false

### Requirement: Recommend replacements
Each non-safe algorithm SHALL carry a migration recommendation naming the standardised replacement (ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, AES-256, SHA-384).

#### Scenario: ECDSA
- WHEN ECDSA-P256 is classified
- THEN the recommendation names ML-DSA

### Requirement: Prioritise findings
Each finding SHALL receive a priority P1 to P4 or OK with a stated reason; P1 covers broken crypto in active use, world-readable private keys and non-PQ key exchange on reachable services; trust anchors and test material are at most P4.

#### Scenario: Reachable TLS
- GIVEN a reachable TLS service offering only X25519
- WHEN findings are prioritised
- THEN it is P1 with a harvest-now-decrypt-later reason

#### Scenario: Root CA
- GIVEN a SHA-1-signed root in the CA store
- WHEN findings are prioritised
- THEN it is P4
