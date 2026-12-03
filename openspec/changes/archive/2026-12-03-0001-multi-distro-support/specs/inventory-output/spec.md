## ADDED Requirements

### Requirement: Package URLs follow the package database
Library components SHALL carry a purl whose type matches the host's package database: deb for dpkg, rpm for rpm, alpm for pacman and apk for apk, with the OS id as namespace.

#### Scenario: Fedora library
- GIVEN a Fedora host where openssl-libs owns libcrypto
- WHEN the CBOM is written
- THEN the OpenSSL component's purl starts with pkg:rpm/fedora/openssl-libs@

### Requirement: Host platform metadata
The CBOM's metadata component SHALL record the OS id, the distribution family and the package database as properties.

#### Scenario: Alpine host
- WHEN a scan runs on Alpine
- THEN the metadata component has properties os:family=alpine and os:package-db=apk
