## Context

`distro-e2e.yml` (from 0001) already runs the expensive part: one container per distribution,
`install.sh`, root and unprivileged scan, strict CycloneDX 1.6 validation. This change adds the
cheap, always-on checks around it and makes the whole pipeline one required status.

## Decisions

### One workflow, one required check (`ci-ok`)
Branch protection needs stable check names. Matrix jobs produce one check per cell, and cells
change whenever a distribution or Python version is added. `ci-ok` (`needs: [lint, unit, distro]`,
`if: !cancelled()`) fails unless all needs report `success`, so the maintainer requires only `ci-ok`
and the matrix can grow without touching repository settings. Reversible: delete the job.

### No silent skips in CI (`PQC_CI_NO_SKIP=1`)
Tests skip when an optional tool or library is missing, which is right on a contributor's laptop
and wrong in CI: the CBOM schema test was skipped in every CI run so far. With the variable set,
`conftest.py` turns any skip into a failed session at the end (all results are still shown).
Ubuntu runners ship `openssl` and `ssh-keygen`; the job installs the schema validator.

### Python 3.8 to 3.14
3.8 is the documented minimum (`project.md`, README, `install.sh`) and still the system Python of
older enterprise distributions. It is end-of-life upstream, so `actions/setup-python` offers it
only on `ubuntu-22.04`; the 3.8 cell runs there, the rest on `ubuntu-24.04`. Raising the minimum
is a separate decision (it changes an invariant), not part of this change.

### Standard-library guard without `sys.stdlib_module_names`
`sys.stdlib_module_names` exists from 3.10 on. The guard falls back to
`sys.builtin_module_names` plus the top-level names found in `sysconfig.get_paths()["stdlib"]`
(excluding `site-packages`/`dist-packages`), so it runs (and never skips) on 3.8 and 3.9 too.

### Lint: correctness only
ruff with `E9` (syntax errors) and `F` (pyflakes: undefined names, unused imports, ...), target
3.8 so newer-only syntax is reported. No formatter and no style rules: reformatting the code base
would bury real diffs, and style is not what the invariants protect. shellcheck at severity
`warning` (info/style findings such as SC2317 for trap handlers are noise). `tests/lint.sh` is the
single entry point so a contributor runs exactly what CI runs.

### OpenSpec validation
`npx -y @fission-ai/openspec@2.1.1 validate --all --strict`, pinned to the newest release that was
at least two weeks old when pinned (2.3.0 was one day old). OpenSpec 2.x needs Node.js >= 22.20, so
the lint job sets up Node 22 with `actions/setup-node`. The CLI's anonymous telemetry is disabled
with `OPENSPEC_TELEMETRY=0`.

### Supply chain
Actions are pinned to full commit SHAs with the release tag as a comment; Dependabot proposes
updates weekly with a 14-day cooldown (GitHub Actions and the pip pins in
`tests/requirements-lint.txt` and `tests/requirements-unit.txt`; the unit file pins per Python
version because pytest 9 and cyclonedx-python-lib 10+ dropped 3.8/3.9). Pinned releases were chosen
at least two weeks old at the time of writing: checkout v7.0.1, setup-python v7.1.0,
setup-node v7.1.0, upload-artifact v7.0.2. The npx-resolved transitive dependencies of the OpenSpec
CLI are not locked; acceptable because the lint job has read-only permissions and no secrets.

### `ci-ok` on cancelled runs
`if: ${{ !cancelled() }}` instead of `always()`: when a newer push supersedes a run, `ci-ok` shows
as cancelled rather than as a red failure. `permissions: contents: read` stays the workflow default.

### External tools and fallbacks
CI-only tools (ruff, shellcheck, OpenSpec CLI, cyclonedx-python-lib) are never runtime
dependencies. `tests/lint.sh` skips a tool that is missing locally with a message, unless
`PQC_CI_NO_SKIP=1` is set (as in CI), in which case a missing tool fails the run.
