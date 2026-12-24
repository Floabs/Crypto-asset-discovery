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
The tool SHALL record every executed command in commands.log, with the exit code when it is not zero, and raw tool outputs under raw/.

#### Scenario: Commands
- WHEN the tool runs openssl list
- THEN the command line appears in commands.log

### Requirement: Exit codes
The tool SHALL exit with 2 when any P1 finding exists, with 3 when an `--image` input cannot be scanned (no inventory is written), and 0 otherwise.

#### Scenario: P1
- GIVEN a world-readable private key
- WHEN the scan ends
- THEN the exit code is 2

#### Scenario: Image input not scannable
- GIVEN an image archive with a tampered layer
- WHEN pqc-inventory --image runs
- THEN the exit code is 3 and no output directory is created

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
The CBOM's metadata component SHALL record the OS id, the distribution family, the package database and the scan target (`pqcinv:scan-target` = `host` for the running host, `rootfs` for an unpacked image or root filesystem, `image` for an image archive or OCI layout) as properties. The host path of a scanned root SHALL NOT be written to the CBOM.

#### Scenario: Alpine host
- WHEN a scan runs on Alpine
- THEN the metadata component has properties os:family=alpine and os:package-db=apk

#### Scenario: Image scan target
- WHEN pqc-inventory --root /tmp/img runs
- THEN the metadata component has property pqcinv:scan-target=rootfs, no property or path contains /tmp/img, and the report names an offline image scan

### Requirement: Report language switch
The tool SHALL accept `--lang` with the values `de`, `en` and `auto`, defaulting to `de` regardless of the environment's locale. Any other value SHALL be rejected with a usage error before the scan starts.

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
cbom.cdx.json and summary.json SHALL NOT depend on `--lang` or on the environment's locale: apart from serial number, timestamps and duration, they SHALL be identical for every language, including `auto`. The CBOM SHALL carry its human-readable texts in German and, as an English text layer, in English for every language.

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
The diff SHALL write Markdown to stdout by default, the diff as JSON to stdout with `--json`, and `diff.md` plus `diff.json` into a directory given with `-o`. The JSON SHALL be language-neutral and identical for identical inputs; `--lang de|en|auto` SHALL select the Markdown language (default de, `auto` resolved as for the scan). Every regression SHALL be shown with its old and new priority and status and the new priority reason.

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

### Requirement: Image provenance metadata
For an image archive or OCI layout the CBOM's metadata component SHALL record the image reference (`pqcinv:image-ref`), the image digest (`pqcinv:image-digest`: the manifest digest for an OCI layout, the image ID = config digest for a legacy Docker archive) and the platform (`pqcinv:image-platform`) when known, and the report SHALL name the image instead of a directory.

#### Scenario: Image archive provenance
- WHEN pqc-inventory --image app.tar runs for the image app:1.4 with manifest digest sha256:abc...
- THEN the metadata component has pqcinv:scan-target=image, pqcinv:image-ref=app:1.4, pqcinv:image-digest=sha256:abc... and pqcinv:image-platform, the report names the image, and no output file contains the temporary unpack directory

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
A component with the same bom-ref and the same content (ignoring evidence and the English text layer properties ending in `_en`) on several hosts SHALL appear once in the merged CBOM; the same bom-ref with different content SHALL appear once per variant, with the original bom-ref kept for the variant of the first host and `<bom-ref>@<host>` for the others. Algorithms SHALL be merged by bom-ref. Every bom-ref SHALL be unique and every dependency SHALL reference existing bom-refs.

#### Scenario: Shared certificate
- GIVEN the same certificate in the trust store of three scanned hosts
- WHEN the scans are merged
- THEN the merged CBOM holds one component for it with `pqc:host_count` 3 and an evidence location per host

#### Scenario: Same path, different content
- GIVEN an sshd configuration with the same bom-ref on two hosts, P2 on one and OK on the other
- WHEN the scans are merged
- THEN the merged CBOM holds two components for it, each attributed to one host

#### Scenario: Scans with and without the English text layer
- GIVEN the same finding in a scan whose CBOM has no `_en` properties and in a scan whose CBOM has them
- WHEN the scans are merged
- THEN the merged CBOM holds one component for it with `pqc:host_count` 2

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
report.md SHALL contain an overview, the caveats, a host table, the fleet priorities ranked by priority and then by number of affected hosts, the algorithms and the libraries across the fleet, in the language chosen with `--lang de|en|auto` (`auto` resolved as for the scan), with the same structure in every language.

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

### Requirement: Automatic language
With `--lang auto` the language SHALL be taken from the environment in gettext order: the effective locale is the first non-empty of `LC_ALL`, `LC_MESSAGES` and `LANG`; when it is unset, `C` or `POSIX` the language SHALL be `en`; otherwise the first supported language in the colon-separated `LANGUAGE` list, then the effective locale's language, and `en` when none is supported.

#### Scenario: Automatic language from the locale
- GIVEN an environment with LANG=de_AT.UTF-8 and no LC_ALL
- WHEN the tool runs with --lang auto
- THEN report.md is German

#### Scenario: Automatic language falls back to English
- GIVEN an environment with LC_ALL=C.UTF-8 and LANGUAGE=de
- WHEN the tool runs with --lang auto
- THEN report.md is English

### Requirement: English CBOM text layer
For each human-readable German property of a CBOM component (`pqc:status_de`, `pqc:priority`, `pqc:priority_reason`, `pqc:recommendation`, `pqc:advisory`, `pqc:flags`, `pqc:purpose`, `pqc:role`, `pqc:protection`) the scan SHALL write an English sibling named with the suffix `_en` (`pqc:status_de` becomes `pqc:status_en`) whenever it writes the German property. The English value SHALL equal the text report.md shows with `--lang en`; the German properties SHALL stay unchanged.

#### Scenario: English recommendation
- GIVEN a host whose inventory contains the algorithm RSA-2048
- WHEN the tool runs with --lang de
- THEN the CBOM component algo:RSA-2048 has `pqc:recommendation` in German and `pqc:recommendation_en` in English

#### Scenario: English priority of a finding
- GIVEN a world-readable 1024-bit RSA private key
- WHEN the tool runs
- THEN its CBOM component has `pqc:priority_en` "P1 critical" and a `pqc:priority_reason_en` that contains "private key readable by all users"

### Requirement: English names of composed components
The scan SHALL write `pqc:name_en` for components whose name the scanner composes (protocols, configurations, secrets) and SHALL NOT write it for names taken from the host (certificate subjects, file names, library names).

#### Scenario: Protocol name
- GIVEN an sshd configuration entry named by the scanner
- WHEN the tool runs
- THEN its CBOM component has `pqc:name_en` and a certificate component has none

### Requirement: SARIF rules reference CWE
Every SARIF rule that corresponds to a weakness class SHALL reference its CWE entries through relationships to the CWE taxonomy of the run and SHALL carry the tag `external/cwe/cwe-N` for each of them. Rule ids SHALL NOT change.

#### Scenario: World-readable key
- GIVEN a world-readable 1024-bit RSA private key at /srv/weak.key
- WHEN findings.sarif is written
- THEN rule `pqc/world-readable-private-key` has a relationship to taxon `732` of the CWE taxonomy and the tag `external/cwe/cwe-732`

#### Scenario: Quantum-vulnerable key exchange
- GIVEN a TLS service on 0.0.0.0:443 that negotiates X25519 without ML-KEM
- WHEN findings.sarif is written
- THEN rule `pqc/classical-kex-exposed` references CWE-327 and the CWE taxonomy contains taxon `327` with MITRE's name

#### Scenario: Every rule is mapped or listed as without weakness
- GIVEN any SARIF rule
- WHEN the mapping table is inspected
- THEN the rule maps to at least one CWE entry, unless it is the embedded-symmetric-crypto rule or the fallback rule

### Requirement: SARIF CWE taxonomy content
`run.taxonomies` SHALL hold one tool component named `CWE` from MITRE with its catalogue version, containing exactly the CWE entries referenced by the run's rules, sorted by number, with MITRE's names regardless of `--lang`. A run whose rules reference no CWE SHALL have no taxonomy.

#### Scenario: Only referenced entries
- WHEN findings.sarif is written
- THEN every taxon of the CWE taxonomy is referenced by at least one rule of the run and every relationship index points at the taxon with the same id

#### Scenario: Language
- WHEN the same inventory is written with --lang de and with --lang en
- THEN the CWE taxonomies and the rule relationships are identical

#### Scenario: No mapped rule
- GIVEN an inventory without prioritised findings
- WHEN findings.sarif is written
- THEN the run has no `taxonomies`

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
