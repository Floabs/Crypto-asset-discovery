## ADDED Requirements

### Requirement: Comparison with older secret findings
`diff` SHALL fold the per-line secret findings of scans written before version 0.2.0 into one finding per file and rule with the worst priority, and SHALL keep the counts per priority of the original scan. Entries of fleet CBOMs SHALL NOT be folded.

#### Scenario: Old scan against new scan
- GIVEN an old scan with three secret findings of one rule in one file and a new scan with one finding with count 3 for it
- WHEN the scans are compared
- THEN the finding is unchanged and no regression is reported

### Requirement: Further secrets are regressions
A P1 or P2 secret finding whose number of matches grew between two scans SHALL be classified as regressed.

#### Scenario: Second password in a known file
- GIVEN two scans of /opt/app/.env with one and with two password assignments, both P2
- WHEN the scans are compared
- THEN the finding is a regression and the exit code is 1

### Requirement: Host values cannot control the console
Control characters in progress messages and notes SHALL be replaced before they are printed or logged.

#### Scenario: Escape sequence in a directory name
- GIVEN a directory whose name contains an escape sequence and a line break
- WHEN a note names it
- THEN the console and commands.log show one line without control characters

## MODIFIED Requirements

### Requirement: Audit trail
The tool SHALL record every executed command in commands.log, with the exit code when it is not zero, and raw tool outputs under raw/.

#### Scenario: Commands
- WHEN the tool runs openssl list
- THEN the command line appears in commands.log

### Requirement: SARIF locations and fingerprints
A SARIF result for a finding with a file SHALL locate it by a uri relative to the base id `HOSTROOT`, which stands for `file:///`; a secret SHALL also carry its first line. Every result SHALL carry a partial fingerprint that depends only on the finding's identity (the key the inventory deduplicates on: kind, path and name, or a finer key such as a certificate fingerprint, an SPKI or a secret's rule), never on priority, status or language.

#### Scenario: Location
- GIVEN a finding for /srv/weak.key
- WHEN findings.sarif is written
- THEN its artifact uri is `srv/weak.key` with uriBaseId `HOSTROOT`

#### Scenario: Two secrets in one file
- GIVEN secrets of two different rules in /srv/.env
- WHEN findings.sarif is written
- THEN the two results have different partial fingerprints

#### Scenario: Stable fingerprint
- GIVEN the same finding in two scans with different languages
- WHEN both SARIF files are compared
- THEN the finding has the same partial fingerprint in both
