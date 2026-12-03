# Tasks

## 1. SARIF

- [x] 1.1 `pqcinv/sarif.py`: rule table (one rule per priority reason, fallback `pqc/other`), results with level, locations relative to HOSTROOT, fingerprints, notifications, run language - unit tests in `tests/unit/test_sarif_html.py`
- [x] 1.2 Vendor the official SARIF 2.1.0 schema in `tests/fixtures/` (SHA-256 pinned); unit tests validate generated SARIF against it; rule coverage test over `output.prioritize`

## 2. HTML

- [x] 2.1 `pqcinv/html_report.py`: closed Markdown renderer for report.md, header, table of contents, priority summary, filterable/sortable findings table, CSP with hashes - unit tests (escaping of hostile values, no external resources, structure parity de/en, well-formed)
- [x] 2.2 New UI texts in `pqcinv/i18n.py`; `tests/unit/test_i18n.py` scans the new modules

## 3. CLI and distro

- [x] 3.1 `cli.py`: write `findings.sarif` and `report.html`, list them in the console summary - CLI e2e test
- [x] 3.2 `tests/distro/check_scan.py` and `tests/distro/validate_sarif.py` (run on the runner by `run.sh`)

## 4. Verification and docs

- [x] 4.1 Full suite, lint; real scan on a Debian-family host; HTML opened in Chromium (offline, console clean, filter works) in de and en
- [x] 4.2 Independent review gates (correctness, security, spec compliance) and a browser check by a fresh agent; findings fixed
- [x] 4.3 README: outputs, SARIF upload to GitHub code scanning

## 5. Roadmap

- [ ] 5.1 Update the ROADMAP.md row of 0007 (status + evidence)
