## MODIFIED Requirements

### Requirement: Prioritise findings
Each finding SHALL receive a priority P1 to P4 or OK with a stated reason; P1 covers broken crypto in active use, world-readable private keys, non-PQ key exchange on reachable services and services that offer no encryption on a reachable address; trust anchors and test material are at most P4.

#### Scenario: Reachable TLS
- GIVEN a reachable TLS service offering only X25519
- WHEN findings are prioritised
- THEN it is P1 with a harvest-now-decrypt-later reason

#### Scenario: Root CA
- GIVEN a SHA-1-signed root in the CA store
- WHEN findings are prioritised
- THEN it is P4

## ADDED Requirements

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
