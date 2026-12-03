## ADDED Requirements

### Requirement: Fleet merge
The tool SHALL provide `pqc-inventory merge SCAN [SCAN ...]`, where each SCAN is a scan output directory (its cbom.cdx.json), a CycloneDX CBOM file written by pqc-inventory, or a directory whose immediate subdirectories are scan output directories, and SHALL merge the scans into one inventory without scanning the merging host. The result SHALL NOT depend on the order of the arguments.

#### Scenario: Parent directory of scans
- GIVEN a directory with the subdirectories web01 and db01, each holding a scan output
- WHEN the tool runs merge with that directory
- THEN the merged inventory contains the hosts web01 and db01

#### Scenario: Argument order
- GIVEN scans A and B
- WHEN the tool merges A B and, separately, B A
- THEN both runs write byte-identical cbom.cdx.json and summary.json

### Requirement: Fleet dedupe
A component with the same bom-ref and the same content (ignoring evidence) on several hosts SHALL appear once in the merged CBOM; the same bom-ref with different content SHALL appear once per variant, with the original bom-ref kept for the variant of the first host and `<bom-ref>@<host>` for the others. Algorithms SHALL be merged by bom-ref. Every bom-ref SHALL be unique and every dependency SHALL reference existing bom-refs.

#### Scenario: Shared certificate
- GIVEN the same certificate in the trust store of three scanned hosts
- WHEN the scans are merged
- THEN the merged CBOM holds one component for it with `pqc:host_count` 3 and an evidence location per host

#### Scenario: Same path, different content
- GIVEN an sshd configuration with the same bom-ref on two hosts, P2 on one and OK on the other
- WHEN the scans are merged
- THEN the merged CBOM holds two components for it, each attributed to one host

### Requirement: Fleet provenance
Each host SHALL appear as an operating-system component with its scan metadata. Every merged component SHALL name the hosts it was found on (dependency from each host component, `pqc:hosts`, `pqc:host_count`) and its evidence locations SHALL be prefixed with the host as `<host>:<path>`.

#### Scenario: Host attribution
- GIVEN a private key found only on db01
- WHEN the scans of web01 and db01 are merged
- THEN only the host component of db01 depends on the key and its location starts with `db01:`

### Requirement: Fleet output files
The merge SHALL write cbom.cdx.json, report.md and summary.json into the directory given with `-o` (default `./pqc-inventory-fleet-<date>`). The CBOM SHALL validate against CycloneDX 1.6 whenever every input does, with a platform component as metadata component, the newest scan timestamp as its timestamp and a serial number derived from the inputs. summary.json and the CBOM SHALL be language-neutral.

#### Scenario: Valid fleet CBOM
- GIVEN two real scans
- WHEN they are merged
- THEN cbom.cdx.json passes strict CycloneDX 1.6 schema validation

### Requirement: Fleet report
report.md SHALL contain an overview, the caveats, a host table, the fleet priorities ranked by priority and then by number of affected hosts, the algorithms and the libraries across the fleet, in the language chosen with `--lang de|en`, with the same structure in every language.

#### Scenario: Fix once, many hosts
- GIVEN a P2 finding on three hosts and another P2 finding on one host
- WHEN the scans are merged
- THEN the fleet priorities list the finding on three hosts first

### Requirement: Fleet caveats
The merge SHALL report as caveats in report.md and summary.json: an input given more than once (merged once), several scans with the same host name (kept, labelled `<name>#2` and so on), different pqc-inventory versions, scans with and without root, and algorithms classified differently on different hosts (the worst classification is used).

#### Scenario: Same input twice
- GIVEN one scan directory passed twice
- WHEN the scans are merged
- THEN the fleet has one host and a caveat names the duplicate input

### Requirement: Fleet exit codes
The merge SHALL exit with 0 when the fleet has no P1 finding, 1 when it has at least one, and 2 on a usage or input error: a missing file, a directory without scans, invalid JSON, a CBOM that is not CycloneDX or not written by pqc-inventory, a merged fleet CBOM as input, a field of an unexpected type, or an output directory that is one of the input scan directories. An input error SHALL NOT print a traceback.

#### Scenario: Foreign CBOM
- GIVEN a CycloneDX file that was not written by pqc-inventory
- WHEN it is passed to merge
- THEN the tool exits with 2 and names the file

#### Scenario: Output directory is an input
- GIVEN a scan directory A
- WHEN the tool runs merge A B -o A
- THEN it exits with 2 and A/cbom.cdx.json is unchanged

### Requirement: Untrusted fleet input
Values from the inputs SHALL be escaped in report.md so that they cannot add Markdown structure, HTML, links or terminal control characters.

#### Scenario: Hostile host name
- GIVEN a scan whose host name contains a newline, a Markdown heading, a link and an escape sequence
- WHEN the scans are merged
- THEN report.md has no heading, link or control character from that value
