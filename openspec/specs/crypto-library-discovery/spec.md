# crypto-library-discovery Specification

## Purpose

Identifies the cryptographic libraries installed on the host, the package and version that provide them, and the algorithms each one supports, so that migrations can be planned per library.

## Requirements

### Requirement: Detect system crypto libraries
The scanner SHALL detect shared crypto libraries known to the dynamic linker (OpenSSL, GnuTLS, Libgcrypt, Nettle, NSS, libsodium, Mbed TLS, wolfSSL, Kerberos k5crypto, liboqs, Botan, Crypto++, libssh, libxcrypt and similar) and record their file paths; where the dynamic-linker cache is unavailable it SHALL search the standard library directories instead.

#### Scenario: OpenSSL installed
- GIVEN libcrypto.so.3 is registered with the dynamic linker
- WHEN the libs module runs
- THEN the inventory contains the library "OpenSSL libcrypto" with that path

#### Scenario: musl without ldconfig cache
- GIVEN an Alpine host where ldconfig -p lists nothing
- WHEN the libs module runs
- THEN libcrypto.so.3 in /usr/lib is still detected as "OpenSSL libcrypto"

### Requirement: Attribute libraries to packages and versions
Each detected library SHALL be attributed to the installed package that owns its file and to that package's version, using the host's package database.

#### Scenario: Package lookup
- GIVEN libssl.so.3 is owned by the installed package libssl3t64 version 3.0.13
- WHEN the libs module runs
- THEN the library entry lists package libssl3t64 with version 3.0.13

#### Scenario: RPM lookup
- GIVEN /usr/lib64/libcrypto.so.3 is owned by the rpm package openssl-libs
- WHEN the libs module runs
- THEN the library entry lists package openssl-libs with its version-release

### Requirement: Enumerate supported algorithms
For each library the scanner SHALL enumerate supported algorithms using the library's own tooling where available (openssl list, gnutls-cli --list, ssh -Q, gpg --version) and exported dynamic symbols otherwise, and classify every algorithm.

#### Scenario: Tool missing
- GIVEN gnutls-cli is not installed
- WHEN the libs module runs
- THEN GnuTLS algorithms are derived from exported symbols and the scan continues

### Requirement: Report PQC capability per library
Each library SHALL be marked PQC-capable when it supports at least one ML-KEM, ML-DSA, SLH-DSA or hybrid PQ key-exchange algorithm.

#### Scenario: OpenSSL 3.0
- GIVEN OpenSSL 3.0 without the oqs provider
- WHEN the inventory is classified
- THEN OpenSSL libcrypto is marked not PQC-capable and the report states that no PQC algorithms are available

### Requirement: Detect language-ecosystem crypto packages
The scanner SHALL detect crypto packages of language ecosystems (Python cryptography/PyCryptodome/PyNaCl, Java Bouncy Castle, JavaScript crypto libraries) by filesystem layout, and SHALL use a syft SBOM for all non-system ecosystems when syft is installed.

#### Scenario: Bouncy Castle jar
- GIVEN /opt/app/lib/bcprov-jdk18on-1.78.1.jar exists
- WHEN the libs module runs
- THEN the inventory contains "Bouncy Castle (Java)" version 1.78.1 with that path

### Requirement: Kernel crypto API
The scanner SHALL record the algorithms registered in the Linux kernel crypto API from /proc/crypto as a library entry.

#### Scenario: Kernel algorithms
- WHEN /proc/crypto lists rsa and ecdh-nist-p256
- THEN the "Linux-Kernel Crypto API" entry contains RSA and ECDH-P256

### Requirement: syft failures are explained
When syft returns no readable SBOM, the scanner SHALL record a note with the reason (exit code, signal or time limit, and syft's error line), keep syft's error output under raw/sbom/ and leave no empty SBOM file behind. When syft reports an error but wrote an SBOM, the scanner SHALL use it and note that it may be incomplete.

#### Scenario: Out of memory
- GIVEN syft is killed with SIGKILL after it created its output file
- WHEN the sbom module runs
- THEN the report says that syft was killed, probably for lack of memory, and no empty SBOM file remains

### Requirement: syft runs offline and searches only package locations
The scanner SHALL run syft without network access by language toolchains, without writing outside the scan's output and temporary directories, and without package download caches, network and shared file systems, container storage, and directories and file types that never declare a package. Shared file systems left out SHALL be named in the report.

#### Scenario: Developer machine with a Go module cache
- GIVEN Go is installed and ~/go/pkg/mod holds many modules
- WHEN the sbom module runs
- THEN syft starts no `go` command, downloads nothing and reports no package from that cache

#### Scenario: Shared folder of a virtual machine
- GIVEN the host's drive is mounted at /mnt/hgfs
- WHEN the sbom module runs
- THEN syft does not read it and the report names /mnt/hgfs

#### Scenario: Package in several versions
- GIVEN the SBOM lists node-forge 0.10.0 and 1.3.1
- WHEN the inventory is written
- THEN one library entry names both versions and the absolute paths of the files that declare them

### Requirement: A slow syft run is visible and limited
The scanner SHALL stop syft after a time limit (60 minutes, `--syft-timeout MIN`, 0 = unlimited). The terminal SHALL show at least once per minute that a running syft or gitleaks is still active, for syft with its last finished step, and the duration of syft's steps SHALL be kept under raw/sbom/.

#### Scenario: Time limit
- GIVEN syft is still running after the time limit
- WHEN the limit is reached
- THEN syft is stopped, the scan continues and the report names the time limit as the reason for the missing SBOM
