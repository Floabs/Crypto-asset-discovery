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

### Requirement: Report language switch
The tool SHALL accept `--lang` with the values `de` and `en`, defaulting to `de` regardless of the environment's locale. Any other value SHALL be rejected with a usage error before the scan starts.

#### Scenario: Default stays German
- GIVEN a host whose environment sets LANG=en_US.UTF-8
- WHEN the tool runs without --lang
- THEN report.md is German

#### Scenario: Unknown language
- WHEN the tool runs with --lang fr
- THEN it exits with a usage error and writes no output directory

### Requirement: Localised human-readable output
With `--lang en` the tool SHALL write report.md, the human-readable values of findings.csv (priority, status, flags, priority reason), console messages and `--help` in English, including fixed texts that scanners attach to findings. Values taken from the host (paths, names, tool output) SHALL pass through unchanged.

#### Scenario: English report
- GIVEN a world-readable 1024-bit RSA private key
- WHEN the tool runs with --lang en
- THEN report.md contains "Migration priorities" and "private key readable by all users" and no German section heading

#### Scenario: English CSV values
- WHEN the tool runs with --lang en and a P1 finding exists
- THEN the priority column of its findings.csv row reads "P1 critical" and the column names are unchanged

#### Scenario: English help
- WHEN the tool runs with --lang en --help
- THEN the usage text is English

### Requirement: Same report structure in every language
report.md SHALL have the same sections, tables, columns and rows in every language; only text differs.

#### Scenario: Structure parity
- GIVEN one inventory
- WHEN report.md is rendered in de and in en
- THEN both have the same number of lines and every table line has the same number of columns

### Requirement: Language-neutral machine output
cbom.cdx.json and summary.json SHALL NOT depend on `--lang`: apart from serial number, timestamps and duration, they SHALL be identical for every language.

#### Scenario: CBOM comparison
- GIVEN the same host state
- WHEN the tool runs once with --lang de and once with --lang en
- THEN the two CBOMs are equal after removing serialNumber and metadata.timestamp, and the two summary.json files are equal after removing seconds

### Requirement: Untranslated text falls back to the source language
A fixed text without a translation SHALL appear in German instead of failing the scan, and every fixed text that the code can place in the report SHALL have an English translation.

#### Scenario: Missing translation at runtime
- GIVEN a scanner note that has no English translation
- WHEN report.md is written with --lang en
- THEN the note appears in German and the scan completes
