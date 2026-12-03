## Why

The inventory's findings end up in two places that report.md and findings.csv serve badly: code-scanning and
vulnerability dashboards (GitHub code scanning, Azure DevOps, DefectDojo, SonarQube, VS Code SARIF viewer), which all
read SARIF 2.1.0, and auditors or managers who want to open one file in a browser without a Markdown viewer and
filter the findings themselves. The NSA advisory of 2026-12-02 turns the inventory into the first artefact of a
migration programme, so its findings have to flow into the tools that track remediation.

## What Changes

- New output `findings.sarif` (SARIF 2.1.0, OASIS standard, errata 01): one result per finding with migration
  priority P1-P4, one rule per priority reason with a stable, language-neutral id (`pqc/world-readable-private-key`
  ...), level and `security-severity` derived from the priority, locations relative to a `HOSTROOT` base
  (`file:///`), stable `partialFingerprints`, scan notes as tool execution notifications. Message and rule texts
  follow `--lang`; ids, levels, locations and fingerprints do not.
- New output `report.html`: a single self-contained file (inline CSS and JavaScript, Content-Security-Policy with
  hashes, no external resource of any kind) that renders the same content as report.md plus a summary of the
  priorities and a filterable, sortable table of all findings. Every value from the host is HTML-escaped. Its text
  follows `--lang` through the 0005 text layer; its structure is identical in every language.
- Console summary lists the two new files.
- Test-only: the official SARIF 2.1.0 JSON schema is vendored under `tests/fixtures/` (checksum-pinned), and the
  unit tests and the distribution tests validate every SARIF file against it.

## Capabilities

### New Capabilities
- (none)

### Modified Capabilities
- `inventory-output`: new requirements "SARIF 2.1.0 output" and "Self-contained HTML report".

## Impact

- Code: new `pqcinv/sarif.py` and `pqcinv/html_report.py`; `pqcinv/cli.py` writes both files; `pqcinv/i18n.py`
  gains the new UI texts. `output.py`, `core.py`, the scanners and the classifier are not edited (keeps 0006
  cbom-diff and 0008 container-image-scan, which run in parallel, conflict-free apart from a few lines in cli.py).
- Tests: `tests/unit/test_sarif_html.py` (schema validation, rule coverage of every priority reason, fingerprints,
  language neutrality, escaping, no external resources, structure parity de/en, CLI end-to-end);
  `tests/unit/test_i18n.py` scans the two new modules for own texts; `tests/distro/check_scan.py` checks both files
  and `tests/distro/validate_sarif.py` validates the SARIF on the runner next to the CBOM.
- Docs: README (outputs, uploading to GitHub code scanning), ROADMAP row.
- Distributions: all (pure output logic, no host interaction).
- Invariants: (1) read-only: the two files are written to the output directory only. (2) no secret material: SARIF
  carries no code snippet and not even the redacted secret hint, only rule, file and line; the HTML shows the same
  redacted hint report.md already shows. (3) deterministic and offline: no network at runtime, the HTML loads nothing,
  SARIF ordering and fingerprints are deterministic; the schema is only used by tests. (4) zero runtime dependencies:
  stdlib only (`json`, `html`, `hashlib`, `base64`, `urllib.parse`); `jsonschema` is a test dependency that the CI
  already installs. (5) the CBOM is unchanged; the new SARIF is itself schema-validated. (6) untouched.
- Compatibility: existing files and exit codes are unchanged; two files are added to the output directory.

## Out of scope

- Uploading SARIF anywhere (the tool stays offline; README shows how to upload with the GitHub CLI/Action).
- Including passing findings (OK) as SARIF results with `kind: pass`; dashboards are for actionable findings.
- A SARIF taxonomy (CWE mapping) - can be added later as `run.taxonomies` without changing rule ids.
- PDF output (the HTML report prints cleanly; print-to-PDF covers it).
- Charts or images in the HTML report.
