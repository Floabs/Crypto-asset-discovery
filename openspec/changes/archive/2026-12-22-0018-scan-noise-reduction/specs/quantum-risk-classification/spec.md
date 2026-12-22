## MODIFIED Requirements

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
