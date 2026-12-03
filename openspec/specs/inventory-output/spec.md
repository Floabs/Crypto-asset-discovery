# inventory-output Specification

## Purpose

Delivers the inventory in machine-readable and human-readable forms that auditors can verify and tools can consume.

## Requirements

### Requirement: CycloneDX 1.6 CBOM
The tool SHALL write cbom.cdx.json that validates against the CycloneDX 1.6 schema, with algorithms, certificates, related crypto material and protocols as cryptographic-asset components, libraries with purl, binaries as applications, and dependencies linking them to algorithms.

#### Scenario: Validation
- WHEN a scan completes
- THEN cbom.cdx.json passes strict CycloneDX 1.6 schema validation

### Requirement: Human report
The tool SHALL write report.md with summary, PQC readiness, migration priorities, algorithms in use versus supported, libraries, binaries, protocols, certificates, keys, secrets and methodology.

#### Scenario: Report
- WHEN a scan completes
- THEN report.md contains a section per priority that has findings

### Requirement: Tabular and summary output
The tool SHALL write findings.csv (semicolon-separated, sorted by priority) and summary.json (counts by status, priority and kind).

#### Scenario: CSV
- WHEN a scan completes
- THEN findings.csv has one row per finding

### Requirement: Audit trail
The tool SHALL record every executed command in commands.log and raw tool outputs under raw/.

#### Scenario: Commands
- WHEN the tool runs openssl list
- THEN the command line appears in commands.log

### Requirement: Exit codes
The tool SHALL exit with 2 when any P1 finding exists and 0 otherwise.

#### Scenario: P1
- GIVEN a world-readable private key
- WHEN the scan ends
- THEN the exit code is 2

### Requirement: Resilient modules
A failing module SHALL NOT abort the scan; its error is recorded under raw/errors/ and in the report notes.

#### Scenario: Failure
- WHEN the configs module raises an exception
- THEN the other modules still run and the outputs are written

### Requirement: PQC basis in output
The CBOM SHALL carry `pqc:math_basis` and, when present, `pqc:advisory` on every algorithm component and `pqc:pq_basis` on findings that use PQC. findings.csv SHALL end with a `pq_basis` column, summary.json SHALL contain `by_pq_basis`, and report.md SHALL contain a "PQC-Vertrauenslage" block in the summary, a *Basis* column in the algorithms-in-use table and a legend of the bases in the methodology section that references `docs/pqc-vertrauenslage.md`.

#### Scenario: Lattice and hash findings
- GIVEN one finding using ML-KEM-768 and one using XMSS
- WHEN the outputs are written
- THEN summary.json counts one lattice-module and one hash finding and the CBOM algorithm ML-KEM-768 has `pqc:math_basis` lattice-module

#### Scenario: No PQC on host
- GIVEN a host whose findings use only RSA/ECC
- WHEN report.md is written
- THEN the PQC-Vertrauenslage block states that RSA/ECC migration has priority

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
