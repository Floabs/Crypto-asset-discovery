## ADDED Requirements

### Requirement: Recognise CA bundles by content
A file with at least ten certificates of which at least 90 percent are CA or self-signed certificates and without a private key SHALL be treated as a CA bundle: its CA certificates belong to a trust store, and the report SHALL name the file with its numbers of expired and of all certificates.

#### Scenario: Bundle shipped with an application
- GIVEN /opt/app/cacert.pem with 80 root certificates, some of them RSA-1024 or expired
- WHEN the findings are prioritised
- THEN they are P4 trust anchors and a note names the file

#### Scenario: Server chain
- GIVEN a file with a server certificate and three CA certificates
- WHEN the keys module runs
- THEN none of them is marked as trust-store certificate because of the file

### Requirement: Certificates in use are no bundle trust anchors
A certificate that a service configuration references in another file (directly or through a symlink, in any format) or that a service presents in a live handshake SHALL NOT become a trust anchor through such a bundle, independent of the order in which the files are read.

#### Scenario: Certificate in use
- GIVEN a certificate that is in a CA bundle and in /opt/app/server.pem, which the nginx configuration references
- WHEN the findings are prioritised
- THEN it is rated as certificate of nginx, not as trust anchor

## MODIFIED Requirements

### Requirement: Mark test material
Key material inside test, example, vendor or documentation trees, inside the download cache of a language toolchain, or embedded in source files, SHALL be marked as test material.

#### Scenario: Library test certs
- GIVEN a key under .../tests/certs/
- WHEN the keys module runs
- THEN it is marked as test material

#### Scenario: Toolchain in the Go module cache
- GIVEN a world-readable private key under /home/alice/go/pkg/mod/golang.org/toolchain@v0.0.1/src/
- WHEN the findings are prioritised
- THEN it is P4 test material
