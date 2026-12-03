# Tasks

## 1. Taxonomy

- [x] 1.1 `RULE_CWES` and `CWE_NAMES` in `pqcinv/sarif.py`; coverage test (every rule mapped or in the exception list, no stale names) in `tests/unit/test_sarif_cwe.py`
- [x] 1.2 `run.taxonomies` with exactly the referenced taxa, `supportedTaxonomies`, rule `relationships` and `external/cwe/cwe-N` tags - unit tests (schema validation de/en, hostile and empty inventories, indices, language neutrality)

## 2. Verification

- [x] 2.1 Real scan on this host (`--fast --lang en`, 790 results): findings.sarif validates against the vendored SARIF 2.1.0 schema; taxa CWE-312, 321, 326, 327, 732, 757 referenced by 11 rules
- [x] 2.2 Full unit suite, `tests/lint.sh`, `openspec validate --strict`

## 3. Docs and roadmap

- [x] 3.1 README: SARIF section names the CWE mapping
- [ ] 3.2 Update the ROADMAP.md row of 0015 (status + evidence)
