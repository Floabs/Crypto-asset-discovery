## Change

- OpenSpec change: `openspec/changes/NNNN-<slug>/`
- ROADMAP row: NNNN-<slug>
- Proposal issue: #

## Verification

- [ ] `openspec validate NNNN-<slug> --strict`
- [ ] `tests/lint.sh` and `python3 -m pytest -q`
- [ ] CI green (`ci-ok`, see CONTRIBUTING.md "CI")
- [ ] Distro tests for affected families (`tests/distro/`)
- [ ] Full scan CBOM validates against CycloneDX 1.6
- [ ] No secret material, scan output or local agent config committed
- [ ] ROADMAP row updated
