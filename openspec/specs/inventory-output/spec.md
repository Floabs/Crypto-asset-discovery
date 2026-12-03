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
The CBOM's metadata component SHALL record the OS id, the distribution family, the package database and the scan target (`pqcinv:scan-target` = `host` for the running host, `rootfs` for an unpacked image or root filesystem) as properties. The host path of a scanned root SHALL NOT be written to the CBOM.

#### Scenario: Alpine host
- WHEN a scan runs on Alpine
- THEN the metadata component has properties os:family=alpine and os:package-db=apk

#### Scenario: Image scan target
- WHEN pqc-inventory --root /tmp/img runs
- THEN the metadata component has property pqcinv:scan-target=rootfs, no property or path contains /tmp/img, and the report names an offline image scan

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

### Requirement: Scan comparison
The tool SHALL provide `pqc-inventory diff OLD NEW`, where OLD and NEW are scan output directories (their cbom.cdx.json) or CycloneDX CBOM files, and SHALL compare the two inventories without scanning the host. Findings SHALL be matched by bom-ref; remaining findings of the same kind at the same first evidence location SHALL be paired as a replacement only when that location holds exactly one finding of that kind in each of the two scans.

#### Scenario: Same scan twice
- GIVEN one scan output directory
- WHEN the tool runs diff with that directory as OLD and NEW
- THEN it reports no new, removed or changed findings and exits with 0

#### Scenario: Renewed certificate
- GIVEN an old scan with an RSA certificate at /etc/app/tls.crt and a new scan with a different ML-DSA certificate at the same path
- WHEN the scans are compared
- THEN the certificate is reported as one replaced finding that migrated, not as one removed and one new finding

#### Scenario: Swapped certificate in a bundle
- GIVEN a bundle file whose other certificates are in both scans, and one certificate was removed and an unrelated P1 certificate was added
- WHEN the scans are compared
- THEN the two are reported as removed and new, and the new one is a regression

#### Scenario: Ambiguous location
- GIVEN two old and two new certificates with different fingerprints in the same bundle file
- WHEN the scans are compared
- THEN the two old ones are removed and the two new ones are new

### Requirement: Change classification
Each matched finding SHALL be classified as improved, regressed, changed or unchanged by comparing (priority, status), priority first. An improved finding whose status moved from broken, vulnerable or legacy to hybrid or safe SHALL be marked as migrated.

#### Scenario: Migrated SSH key exchange
- GIVEN the sshd protocol finding moves from P2 quantum-vulnerable to OK hybrid
- WHEN the scans are compared
- THEN the finding is improved and marked migrated

### Requirement: Regression rule
A regression SHALL be a matched finding whose risk got worse or a new finding with priority P1 or P2. New findings with priority P3, P4 or OK SHALL be listed but SHALL NOT count as regressions.

#### Scenario: New world-readable key
- GIVEN the new scan has an additional world-readable private key with priority P1
- WHEN the scans are compared
- THEN the key is a new finding and a regression

#### Scenario: New P3 finding
- GIVEN the new scan has an additional quantum-vulnerable certificate with priority P3
- WHEN the scans are compared
- THEN the certificate is a new finding and not a regression

### Requirement: Algorithm and library changes
The diff SHALL report algorithms as new, removed or reclassified and libraries as new, removed or changed (version, PQC capability, status). Neither SHALL count as a regression.

#### Scenario: OpenSSL upgrade
- GIVEN the OpenSSL library moves from version 3.0 without PQC to 3.5 with ML-KEM
- WHEN the scans are compared
- THEN the library is changed with the new version and PQC capability and the exit code is 0

### Requirement: Comparison output
The diff SHALL write Markdown to stdout by default, the diff as JSON to stdout with `--json`, and `diff.md` plus `diff.json` into a directory given with `-o`. The JSON SHALL be language-neutral and identical for identical inputs; `--lang de|en` SHALL select the Markdown language (default de). Every regression SHALL be shown with its old and new priority and status and the new priority reason.

#### Scenario: Deterministic JSON
- WHEN the same two scans are compared twice with `--json`
- THEN both outputs are byte-identical

#### Scenario: Output directory
- WHEN the diff runs with -o DIR
- THEN DIR contains diff.md and diff.json and nothing else is written

### Requirement: Comparison caveats
The diff SHALL list a caveat when the two scans differ in host name, root privileges or pqc-inventory version, or when NEW is older than OLD, and SHALL still compare them.

#### Scenario: Different privileges
- GIVEN OLD was scanned as root and NEW without root
- WHEN the scans are compared
- THEN the output lists a privileges caveat

### Requirement: Comparison exit codes
The diff SHALL exit with 0 when there is no regression, 1 when there is at least one regression and 2 on a usage error or an input that is missing, not JSON or not a CycloneDX BOM.

#### Scenario: Regression in CI
- GIVEN a new scan with a regression
- WHEN the diff runs
- THEN the exit code is 1

#### Scenario: Not a CBOM
- GIVEN NEW is a JSON file without bomFormat CycloneDX
- WHEN the diff runs
- THEN it prints an error naming the file and exits with 2
