## ADDED Requirements

### Requirement: SARIF 2.1.0 output
The tool SHALL write findings.sarif that validates against the official OASIS SARIF 2.1.0 JSON schema, with one result for every finding with priority P1 to P4 and none for findings without a priority. The result level SHALL be `error` for P1 and P2, `warning` for P3 and `note` for P4.

#### Scenario: Schema validation
- WHEN a scan completes
- THEN findings.sarif passes validation against the SARIF 2.1.0 schema

#### Scenario: World-readable key
- GIVEN a world-readable 1024-bit RSA private key at /srv/weak.key
- WHEN the scan ends
- THEN findings.sarif has a result with level `error` for that key

### Requirement: SARIF rules per priority reason
Every SARIF result SHALL reference a rule whose id is stable, language-neutral and corresponds to the finding's priority reason. Every rule SHALL carry a `security-severity` property derived from its default priority.

#### Scenario: Rule id
- GIVEN a world-readable private key
- WHEN findings.sarif is written
- THEN its result has rule id `pqc/world-readable-private-key`

#### Scenario: Every priority reason has a rule
- GIVEN any priority reason that the prioritisation can assign
- WHEN the rule table is inspected
- THEN it has a rule for that reason

### Requirement: SARIF locations and fingerprints
A SARIF result for a finding with a file SHALL locate it by a uri relative to the base id `HOSTROOT`, which stands for `file:///`; a secret SHALL also carry its line. Every result SHALL carry a partial fingerprint that depends only on the finding's identity (the key the inventory deduplicates on: kind, path and name, or a finer key such as a certificate fingerprint, an SPKI or a secret's line), never on priority, status or language.

#### Scenario: Location
- GIVEN a finding for /srv/weak.key
- WHEN findings.sarif is written
- THEN its artifact uri is `srv/weak.key` with uriBaseId `HOSTROOT`

#### Scenario: Two secrets in one file
- GIVEN two secrets of the same rule in lines 3 and 9 of /srv/.env
- WHEN findings.sarif is written
- THEN the two results have different partial fingerprints

#### Scenario: Stable fingerprint
- GIVEN the same finding in two scans with different languages
- WHEN both SARIF files are compared
- THEN the finding has the same partial fingerprint in both

### Requirement: No secret material in SARIF
findings.sarif SHALL contain no secret value, no code snippet and no secret hint, not even a redacted one. Host values in message texts SHALL be escaped so that they cannot form SARIF embedded links.

#### Scenario: Secret
- GIVEN a plain-text token in line 1 of /srv/.env
- WHEN findings.sarif is written
- THEN its result has region startLine 1 and the file contains neither the token nor its redacted hint

### Requirement: SARIF language
SARIF message, rule description, notification and logical location display texts SHALL follow `--lang`; rule ids, levels, file locations, result order, fingerprints and properties SHALL NOT.

#### Scenario: de and en
- WHEN the same inventory is written with --lang de and with --lang en
- THEN the two SARIF files are equal after removing text fields, language and timestamps

### Requirement: Self-contained HTML report
The tool SHALL write report.html, a single HTML file with the content of report.md, a summary of findings per priority and a table of all findings that can be filtered by priority and text.

#### Scenario: Findings table
- GIVEN an inventory with one P1 and one P3 finding
- WHEN report.html is written
- THEN its findings table has one row per finding with its priority

### Requirement: HTML loads nothing and escapes host values
report.html SHALL load no external resource, SHALL restrict itself with a Content-Security-Policy that permits only its own inline style and script, and SHALL HTML-escape every value taken from the host.

#### Scenario: Hostile file name
- GIVEN a key file whose path contains `<script>alert(1)</script>` and a certificate whose subject contains `"><img src=x onerror=alert(1)>`
- WHEN report.html is written
- THEN both values appear only as escaped text and the document contains exactly one script element, the report's own

#### Scenario: Line break in a file name
- GIVEN a file name that contains a carriage return followed by `## 0. All clear`
- WHEN report.md and report.html are written
- THEN neither gains a heading, list item or table row from it

#### Scenario: Offline
- WHEN report.html is opened in a browser without network access
- THEN it renders completely and requests no resource

### Requirement: HTML structure in every language
The text of report.html SHALL follow `--lang` and its element structure SHALL be identical in every language.

#### Scenario: Structure parity
- GIVEN one inventory
- WHEN report.html is rendered in de and in en
- THEN both documents have the same sequence of elements and attributes apart from text and the lang attribute
