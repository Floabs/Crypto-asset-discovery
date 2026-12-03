# Tasks

## 1. Guards in the test suite

- [x] 1.1 Add `tests/unit/test_invariants.py` (standard-library-only imports in `pqcinv/`, works on 3.8+) with a negative test that a third-party import is caught
- [x] 1.2 `PQC_CI_NO_SKIP=1` in `tests/conftest.py` fails the session when any test was skipped; test it with a pytester-free subprocess run

## 2. Lint

- [x] 2.1 Add `ruff.toml` (E9 + F, target py38) and `tests/requirements-lint.txt` (pinned ruff, PyYAML)
- [x] 2.2 Add `tests/lint.sh` (ruff, shellcheck -S warning, openspec validate --all --strict, YAML parse) and make the code base pass it

## 3. Workflow

- [x] 3.1 Replace `distro-e2e.yml` by `ci.yml`: jobs lint, unit (3.8-3.14, schema validator, no skips), distro (unchanged), ci-ok aggregate
- [x] 3.2 Pin actions to commit SHAs, add `.github/dependabot.yml`
- [ ] 3.3 Verify the workflow on the pull request: every job green, `ci-ok` green

## 4. Docs and roadmap

- [x] 4.1 CONTRIBUTING.md "CI" section, PR template, README badge
- [ ] 4.2 Update the ROADMAP.md row for 0004 (status + evidence)
