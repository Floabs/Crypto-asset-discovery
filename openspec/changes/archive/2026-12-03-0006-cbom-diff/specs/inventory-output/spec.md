## ADDED Requirements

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
