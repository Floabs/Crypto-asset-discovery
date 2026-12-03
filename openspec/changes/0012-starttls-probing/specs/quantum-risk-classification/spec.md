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
