## Why

Change 0001 added a GitHub Actions workflow (`distro-e2e.yml`) that runs the unit tests on two
Python versions and one container scan per distribution. It covers behaviour, but several
project invariants are still only checked by a reviewer reading the diff:

- **CBOM schema validation in the unit job is skipped.** The job installs only `pytest`, so
  `test_cbom_validates_against_cyclonedx_schema` hits `importorskip` and passes silently.
- **Python 3.8+** is promised in `openspec/project.md`, README and `install.sh`, but CI tests
  3.9 and 3.13 only.
- **Standard library only at runtime** (invariant 4) has no automated guard; one stray
  `import requests` would ship.
- **Specs are not validated.** `openspec validate --strict` runs only if the author remembers.
- **Shell scripts** (`install.sh` runs as root on the user's host) are not linted.
- Third-party actions are referenced by mutable tags and nothing keeps them up to date.
- There is no single status check that branch protection can require.

## What Changes

- Rename `.github/workflows/distro-e2e.yml` to `ci.yml` (workflow name `ci`) with four jobs:
  - `lint`: `tests/lint.sh` = ruff (syntax errors and pyflakes rules, target Python 3.8),
    shellcheck (severity warning) on every shell script, `openspec validate --all --strict`
    (pinned OpenSpec 2.1.1, Node 22), YAML parse of workflow, issue-form and dependabot files.
  - `unit`: Python 3.8 to 3.14, installs `cyclonedx-python-lib[json-validation]` so schema
    validation really runs, and sets `PQC_CI_NO_SKIP=1`: any skipped test fails the job.
  - `distro`: unchanged matrix (10 distributions + 2 external-tool runs).
  - `ci-ok`: aggregate job that fails unless every other job succeeded; the one check to require.
- `tests/unit/test_invariants.py`: AST-based guard that every import in `pqcinv/` is either
  `pqcinv` itself or a standard-library module; works on Python 3.8 (no `sys.stdlib_module_names`).
- `tests/conftest.py`: `PQC_CI_NO_SKIP=1` turns skipped tests into a failed session.
- `ruff.toml` (lint config only, no formatting rules), `tests/lint.sh` (same lint locally and in CI).
- All actions pinned to full commit SHAs (with version comment); `.github/dependabot.yml`
  updates GitHub Actions and the CI pip pins (`tests/requirements-*.txt`) weekly.
- CONTRIBUTING.md: a "CI" section (jobs, how to run them locally); PR template references it;
  README badge.
- ROADMAP.md row 0004 updated.

No runtime behaviour changes, so no spec delta (`skip_specs: true`).

## Impact

- Invariants: none of the six is affected at runtime; the change adds automated checks for
  invariants 4 (standard library only, Python 3.8+) and 5 (CBOM validates against CycloneDX 1.6).
- Distro families: all (the distro matrix stays as is).
- Out of scope: branch protection settings (repository admin, done by the maintainer in the
  GitHub UI: require `ci-ok`), release automation and packaging, coverage reports, a code formatter,
  secret scanning of the repository itself (GitHub's built-in push protection covers it).
