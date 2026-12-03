## ADDED Requirements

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
