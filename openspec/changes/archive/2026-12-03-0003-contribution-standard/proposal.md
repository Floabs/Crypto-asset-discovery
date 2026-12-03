## Why

pqc-inventory is public and meant to be extended by others, including coding agents. Without a
standard, contributions arrive as unscoped code PRs that bypass the specs and the roadmap. We want
every outside idea to enter the same pipeline the maintainer uses: an OpenSpec change proposal,
triaged into a ROADMAP.md row, then implemented one slice per pull request.

## What Changes

- `CONTRIBUTING.md`: the contribution standard for humans and agents. Flow: explore the repo with
  OpenSpec, write the problem down, file a change-proposal issue; the maintainer triages it into a
  ROADMAP row; implementation happens as one change = one PR.
- `AGENTS.md` (plus a one-line `CLAUDE.md` pointer): operating rules for coding agents working in
  this repo (invariants, commands, what never to commit, how to file a proposal).
- `.github/ISSUE_TEMPLATE/change-proposal.yml`: structured issue form whose fields map 1:1 onto an
  OpenSpec proposal (why, what changes, capabilities, invariants, distro families, scenarios, out
  of scope). `bug-report.yml` for defects and `config.yml` that disables blank issues.
- `.github/pull_request_template.md`: links the change and the ROADMAP row, lists verification.
- ROADMAP.md row 0003 updated.

No runtime behaviour changes, so no spec delta (`skip_specs: true`).

## Impact

- Invariants: none affected (documentation and repository metadata only).
- Distro families: all (process applies to every change).
- Out of scope: CI (slice 0004), labels/automation that converts issues into changes, any
  maintainer-private tooling.
