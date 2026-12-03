## Why

Change 0007 writes findings.sarif with one rule per priority reason, but the rules carry no weakness
classification. Code-scanning dashboards (GitHub code scanning, DefectDojo, SonarQube) group, filter and
report findings by CWE; without it pqc-inventory results stand apart from every other scanner's output and
compliance reports that count "CWE-327 findings" miss them. 0007 left this explicitly out of scope
("can be added later as `run.taxonomies` without changing rule ids"). ROADMAP row 0015.

## What Changes

- `pqcinv/sarif.py`: a CWE mapping per SARIF rule (`RULE_CWES`, one or more CWE ids, most specific first) and
  the official CWE names of the referenced entries (`CWE_NAMES`, MITRE CWE 4.21, 2026-10-28).
- Every SARIF run with at least one mapped rule carries `run.taxonomies` with one `toolComponent` named `CWE`
  (MITRE, version, release date, `isComprehensive: false`) holding exactly the CWE entries the run's rules
  reference, sorted numerically; `tool.driver.supportedTaxonomies` points at it.
- Every mapped rule gets `relationships` to its taxa (`kinds: ["relevant"]`, `toolComponent` + index) and the
  tag `external/cwe/cwe-N`, which GitHub code scanning displays as the alert's CWE.
- Mapping: quantum-vulnerable or classically broken algorithms CWE-327, negotiable broken algorithm also
  CWE-757 (downgrade), strength/level gaps (CNSA 2.0, lattice below the highest level) CWE-326, world-readable
  private key CWE-732, plaintext secrets CWE-312 (world-readable: also CWE-732), unencrypted services CWE-319,
  test/example key material from packages CWE-321. Embedded symmetric crypto (informational P4) and the
  fallback rule have no CWE.
- Rule ids, levels, fingerprints, result order and all existing properties stay unchanged. CWE names are
  MITRE's English names in every `--lang`.
- README: SARIF section names the CWE mapping.

## Capabilities

### Modified Capabilities
- `inventory-output`: SARIF rules reference CWE weaknesses through a CWE taxonomy.

## Impact

`pqcinv/sarif.py`, `tests/unit/test_sarif_cwe.py`, README. No new dependency, no network access: the CWE
names are a static table. The distro E2E already validates every scan's SARIF against the vendored schema.

## Out of scope

- OWASP, CAPEC or NIST SP 800-53 taxonomies.
- Per-result taxa (`result.taxa`): the classification is per rule; a result inherits it.
- Shipping the full CWE catalogue: only referenced entries are written.
