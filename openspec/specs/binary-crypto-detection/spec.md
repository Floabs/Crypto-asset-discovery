# binary-crypto-detection Specification

## Purpose

Finds which executables and libraries use cryptography: dynamically through crypto libraries, or through embedded and self-written implementations that a library upgrade cannot fix.

## Requirements

### Requirement: Record crypto-library linkage
For every ELF file in the scanned directories the scanner SHALL read its DT_NEEDED entries and record which crypto libraries it links, without executing the file.

#### Scenario: Linked binary
- GIVEN /usr/bin/curl links libssl.so.3
- WHEN the binaries module runs
- THEN curl is counted as a user of OpenSSL libssl and listed in raw/binaries/linked-crypto.tsv

### Requirement: Detect embedded crypto constants
The scanner SHALL search ELF files for byte signatures of well-known crypto constants (AES S-box/T-tables, SHA-1/SHA-2 constants, MD5, Keccak, ChaCha20, DES, Blowfish, Camellia, SM4, Ed25519 and P-256 parameters, PKCS#1 DigestInfo, ML-KEM and ML-DSA zeta tables) and report matches as indicators of an own or statically linked implementation.

#### Scenario: Static AES
- GIVEN a statically linked binary contains the AES S-box
- WHEN the binaries module runs
- THEN the binary is reported with constant "AES (S-Box)" as an own/static implementation candidate

### Requirement: Detect bundled crypto libraries and Go binaries
The scanner SHALL detect embedded library version strings (OpenSSL, BoringSSL, LibreSSL, Mbed TLS, wolfSSL, GnuTLS, NSS, liboqs, rustls, ring) not explained by dynamic linkage, and Go binaries with the crypto packages they contain.

#### Scenario: Go binary
- GIVEN a Go binary containing crypto/ecdsa and crypto/tls
- WHEN the binaries module runs
- THEN it is reported as a Go binary with ECDSA among its algorithms

### Requirement: Skip known crypto libraries for constant search
Files that are themselves detected crypto libraries SHALL NOT be reported as own implementations.

#### Scenario: libcrypto itself
- WHEN libcrypto.so.3 contains the AES S-box
- THEN it is not listed as a binary with own crypto

### Requirement: Fast mode
With --fast the scanner SHALL record linkage only and skip the constant and string search.

#### Scenario: Fast run
- WHEN the tool runs with --fast
- THEN no binary is reported for embedded constants and linkage is still recorded
