# Tasks

## 1. Fixes

- [x] 1.1 Output marker, `RootFS.walk` skips marked and legacy outputs (live and image), `in_scan_output` for gitleaks results, report note - `tests/unit/test_user_path.py`
- [x] 1.2 Note for missing core tools (de/en) - unit test with an empty PATH
- [x] 1.3 Distinct places as priority examples - unit test with a four-certificate bundle
- [x] 1.4 gitleaks findings: same file filter and test/vendor classification as the built-in rules, own package directory excluded - unit test with a fake gitleaks
- [x] 1.5 `pqcinv/sarif.py` docstring reworded: gitleaks matched it as generic-api-key in every copy of the source
- [x] 1.6 install.sh: release redirect fallback, clear skip messages (shellcheck clean)

## 2. Verification

- [x] 2.1 Full unit suite, `tests/lint.sh`, `openspec validate 0017-user-path-fixes --strict`
- [x] 2.2 Fresh Ubuntu 24.04 container: README path from a clone of this branch, second scan reports no earlier output

## 3. Docs and roadmap

- [x] 3.1 README: minimal systems, output location, missing tools, version pinning, update, uninstall, marker
- [x] 3.2 ROADMAP.md row 0017
