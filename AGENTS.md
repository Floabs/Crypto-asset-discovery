# Agent instructions

Rules for coding agents (Claude Code, Codex, Cursor, Copilot, ...) working in this repository.
Humans: see [CONTRIBUTING.md](CONTRIBUTING.md).

## Read first

1. [`openspec/project.md`](openspec/project.md): purpose, the six invariants, platforms, capabilities.
2. [`ROADMAP.md`](ROADMAP.md): what is shipped, in flight and planned, with reserved change numbers.
3. The spec of the capability you touch: `openspec/specs/<capability>/spec.md`.

## If you were asked to propose or fix something

- Use OpenSpec explore mode (`.agents/skills/openspec-explore`) to understand the problem against
  the specs before writing code.
- Contradicts an existing scenario -> it is a bug: fix it with a regression test, or file a Bug report.
- New behaviour and no matching ROADMAP row -> **file a Change proposal issue** (form in
  `.github/ISSUE_TEMPLATE/change-proposal.yml`). Do not open a PR with a new change directory and
  do not pick a change number yourself.
- New behaviour with a ROADMAP row assigned to you -> implement exactly that change, one PR.

## Working on a change

- Branch `NNNN-<slug>`; change directory `openspec/changes/NNNN-<slug>/`.
- `openspec validate NNNN-<slug> --strict` before every commit that touches the change.
- Tests: `python3 -m pytest -q` (no root, no network). Lint: `tests/lint.sh`. Distribution behaviour: `tests/distro/`.
  CI (`ci.yml`) runs all three; the required status is `ci-ok`, and in CI a skipped test fails.
- Keep the scan output valid: a full scan must produce a CBOM that validates against CycloneDX 1.6.
- Final task: update the change's ROADMAP row.

## Never

- Modify the scanned host, call remote services at runtime, or add a hard runtime dependency
  outside the Python standard library.
- Commit secret material: private keys, tokens, passwords, real host scan output. Fixtures use
  freshly generated throwaway keys.
- Commit generated scan output, virtualenvs, `__pycache__`, or local agent configuration.
- Edit `openspec/specs/` directly; specs change only by archiving a change.
