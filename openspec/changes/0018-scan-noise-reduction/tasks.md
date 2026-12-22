# Tasks

## 1. Secrets

- [x] 1.1 One finding per file and rule with count and lines (CBOM, CSV, report) - `tests/unit/test_scan_noise.py`
- [x] 1.2 Download caches left out and named; keys in them are test material - unit tests incl. credentials next to a cache
- [x] 1.3 Confidence of generic rules, new reasons with SARIF rules and CWE mapping - unit test per kind of file
- [x] 1.4 gitleaks failure noted, a stale report is never reused - unit test

## 2. Certificates

- [x] 2.1 CA bundles by content, revoked for certificates in use, note - unit tests incl. both read orders
- [x] 2.2 Expired, broken and unused is P3 - unit test
- [x] 2.3 `certifi` hint matches the package directory only - unit test

## 3. Configuration and tools

- [x] 3.1 nginx/HAProxy comments - unit tests
- [x] 3.2 syft failure reason, stderr in raw/, exit codes in commands.log - unit tests with a fake syft

## 4. Comparison

- [x] 4.1 `diff` folds older secret findings - unit tests; checked against the CBOM of the workstation scan

## 5. Verification and docs

- [x] 5.1 Full unit suite, `tests/lint.sh`, strict validation, real scan with a schema-valid CBOM and SARIF
- [x] 5.2 Independent reviews (correctness, security, spec and end-to-end)
- [x] 5.3 README
- [x] 5.4 ROADMAP.md row 0018
