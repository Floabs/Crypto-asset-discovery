## Change

- OpenSpec change: `openspec/changes/NNNN-<slug>/`
- ROADMAP row: NNNN-<slug>
- Proposal issue: #

## Verification

- [ ] `openspec validate NNNN-<slug> --strict`
- [ ] `python3 -m pytest -q`
- [ ] Distro tests for affected families (`tests/distro/`)
- [ ] Full scan CBOM validates against CycloneDX 1.6
- [ ] No secret material, scan output or local agent config committed
- [ ] ROADMAP row updated
