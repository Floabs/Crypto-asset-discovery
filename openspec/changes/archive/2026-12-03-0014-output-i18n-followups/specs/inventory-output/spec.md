## MODIFIED Requirements

### Requirement: Report language switch
The tool SHALL accept `--lang` with the values `de`, `en` and `auto`, defaulting to `de` regardless of the environment's locale. Any other value SHALL be rejected with a usage error before the scan starts.

#### Scenario: Default stays German
- GIVEN a host whose environment sets LANG=en_US.UTF-8
- WHEN the tool runs without --lang
- THEN report.md is German

#### Scenario: Unknown language
- WHEN the tool runs with --lang fr
- THEN it exits with a usage error and writes no output directory

### Requirement: Language-neutral machine output
cbom.cdx.json and summary.json SHALL NOT depend on `--lang` or on the environment's locale: apart from serial number, timestamps and duration, they SHALL be identical for every language, including `auto`. The CBOM SHALL carry its human-readable texts in German and, as an English text layer, in English for every language.

#### Scenario: CBOM comparison
- GIVEN the same host state
- WHEN the tool runs once with --lang de and once with --lang en
- THEN the two CBOMs are equal after removing serialNumber and metadata.timestamp, and the two summary.json files are equal after removing seconds

### Requirement: Comparison output
The diff SHALL write Markdown to stdout by default, the diff as JSON to stdout with `--json`, and `diff.md` plus `diff.json` into a directory given with `-o`. The JSON SHALL be language-neutral and identical for identical inputs; `--lang de|en|auto` SHALL select the Markdown language (default de, `auto` resolved as for the scan). Every regression SHALL be shown with its old and new priority and status and the new priority reason.

#### Scenario: Deterministic JSON
- WHEN the same two scans are compared twice with `--json`
- THEN both outputs are byte-identical

#### Scenario: Output directory
- WHEN the diff runs with -o DIR
- THEN DIR contains diff.md and diff.json and nothing else is written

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

### Requirement: Fleet report
report.md SHALL contain an overview, the caveats, a host table, the fleet priorities ranked by priority and then by number of affected hosts, the algorithms and the libraries across the fleet, in the language chosen with `--lang de|en|auto` (`auto` resolved as for the scan), with the same structure in every language.

#### Scenario: Fix once, many hosts
- GIVEN a P2 finding on three hosts and another P2 finding on one host
- WHEN the scans are merged
- THEN the fleet priorities list the finding on three hosts first

## ADDED Requirements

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
