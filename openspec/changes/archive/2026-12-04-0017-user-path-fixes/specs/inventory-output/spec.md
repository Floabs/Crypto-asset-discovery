## ADDED Requirements

### Requirement: Earlier outputs are not scanned
Every scan output directory SHALL contain the marker file `.pqc-inventory-output`. A scan SHALL NOT report files inside a directory that holds this marker or both `cbom.cdx.json` and `summary.json`, neither from its own traversal nor from external tools, and the report SHALL name every such directory it skipped. The scan's own output and temporary directories SHALL never be reported.

#### Scenario: Second scan after install.sh --run
- GIVEN a first scan written to /home/alice/Crypto-asset-discovery/pqc-inventory-host-1
- WHEN a second scan covers /home
- THEN no finding of the second scan lies in that directory, the second scan has the same findings as the first and the report notes the skipped directory

#### Scenario: Output of an older version
- GIVEN a directory with cbom.cdx.json and summary.json but without the marker
- WHEN a scan covers its parent directory
- THEN the directory is skipped and named in the report

#### Scenario: Application SBOM
- GIVEN a directory holding only cbom.cdx.json next to application files
- WHEN a scan covers it
- THEN the directory is scanned

### Requirement: Own code is not host material
On the live host the scan SHALL NOT report files of the running pqc-inventory package itself.

#### Scenario: Installed tool with gitleaks
- GIVEN pqc-inventory installed in /opt/pqc-inventory and gitleaks reporting a rule table in /opt/pqc-inventory/pqcinv/sarif.py
- WHEN the host is scanned
- THEN no finding lies in /opt/pqc-inventory/pqcinv

### Requirement: Distinct priority examples
The examples of a priority table row SHALL be distinct places; the count SHALL remain the number of findings.

#### Scenario: Certificate bundle
- GIVEN one PEM bundle with four certificates of the same priority reason
- WHEN report.md is written
- THEN the row counts 4 findings and names the bundle path once
