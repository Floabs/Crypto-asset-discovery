## MODIFIED Requirements

### Requirement: Earlier outputs are not scanned
Every scan output directory SHALL contain the marker file `.pqc-inventory-output`. A scan SHALL NOT report files inside a directory that holds this marker or both `cbom.cdx.json` and `summary.json`, or inside a directory that holds only the `diff.md` and `diff.json` of a comparison, neither from its own traversal nor from external tools, and the report SHALL name every such directory it skipped. The scan's own output and temporary directories SHALL never be reported.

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

#### Scenario: Output of a comparison
- GIVEN `pqc-inventory diff OLD NEW -o /root/compare` wrote into a new directory
- WHEN a scan covers /root
- THEN no finding lies in /root/compare and the report names it

#### Scenario: Comparison written into a used directory
- GIVEN diff.md and diff.json lie next to other files
- WHEN a scan covers that directory
- THEN the directory is scanned
