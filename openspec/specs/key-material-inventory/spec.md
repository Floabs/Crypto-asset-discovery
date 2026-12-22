# key-material-inventory Specification

## Purpose

Inventories certificates, keys, keystores and keyrings on the host with metadata only, and attributes each item to the program or user that relies on it.

## Requirements

### Requirement: Discover key material by content
The scanner SHALL find X.509 certificates, private and public keys, CSRs, DH parameters, OpenSSH keys, authorized_keys, known_hosts, PKCS#12 files, Java keystores, OpenPGP keyrings and Kerberos keytabs by content and extension in the default directories or the given --key-paths, skipping files above the size limit.

#### Scenario: PEM bundle
- GIVEN a .pem file with two certificates
- WHEN the keys module runs
- THEN both certificates are inventoried

### Requirement: Never output private material
The scanner MUST NOT write private key bytes, passphrases or secret values to any output; it SHALL record only type, size, curve, public fingerprint, path, owner, mode, owning package and user.

#### Scenario: Private key
- WHEN an unencrypted RSA private key is found
- THEN the outputs contain its algorithm, size and SPKI fingerprint and no part of the private key

### Requirement: Describe certificates
Each certificate SHALL be recorded once per SHA-256 fingerprint with subject, issuer, validity, serial, signature algorithm, key algorithm and size, CA flag, self-signed flag, every path where it occurs, and whether it belongs to a CA trust store.

#### Scenario: Duplicate
- GIVEN the same certificate in two files
- WHEN the keys module runs
- THEN one certificate entry lists both paths

### Requirement: Read OpenSSH key metadata without passphrase
For OpenSSH private keys the scanner SHALL read algorithm, size and fingerprint from the unencrypted public section and report whether the key is passphrase-protected.

#### Scenario: Encrypted key
- GIVEN an RSA-3072 OpenSSH key with a passphrase
- WHEN the keys module runs
- THEN it is reported as RSA-3072, encrypted, with its SHA256 fingerprint

### Requirement: Attribute key material to programs
Each item SHALL be attributed using references from configuration files under /etc, the owning package, known path conventions and the owning user's home directory.

#### Scenario: nginx certificate
- GIVEN /etc/nginx/sites-enabled/site references /etc/ssl/certs/site.pem
- WHEN the keys module runs
- THEN the certificate's used_by contains nginx

### Requirement: Flag risky storage
The scanner SHALL flag world-readable private keys, unencrypted private keys, RSA keys below 2048 bits, expired certificates and certificates valid beyond 2030 with a quantum-vulnerable algorithm.

#### Scenario: World-readable key
- GIVEN a private key with mode 0644
- WHEN the keys module runs
- THEN the key carries the flag that it is world-readable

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

### Requirement: Read keyrings without modifying them
OpenPGP keyrings SHALL be read from a private copy so the user's GnuPG home is never modified, and secret-key presence SHALL be detected by keygrip only.

#### Scenario: GnuPG home
- WHEN a user's pubring.kbx is scanned
- THEN no file in that user's ~/.gnupg changes

### Requirement: Recognise repository-signing keyrings
Keys with which the package manager verifies repositories SHALL be attributed to that package manager and treated as trust anchors whose migration lies with the distribution, on every supported family.

#### Scenario: RPM repository key
- GIVEN an RSA public key in /etc/pki/rpm-gpg/
- WHEN the keys module runs
- THEN it is attributed to RPM and prioritised P4 as a distribution trust anchor

#### Scenario: Alpine repository key
- GIVEN an RSA public key in /etc/apk/keys/
- WHEN the keys module runs
- THEN it is attributed to apk and prioritised P4 as a distribution trust anchor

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
