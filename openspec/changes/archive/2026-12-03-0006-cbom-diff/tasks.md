# Tasks

## 1. Comparison core

- [x] 1.1 `pqcinv/diff.py`: load a scan directory or CBOM file with input validation (exit 2), extract findings, algorithms, libraries and metadata - unit tests in `tests/unit/test_diff.py`
- [x] 1.2 Matching by bom-ref and unambiguous (kind, location) replacement - unit tests (renewed certificate, ambiguous bundle)
- [x] 1.3 Classification improved/migrated/regressed/changed/unchanged, new/removed, regression rule, algorithms and libraries, caveats - unit tests

## 2. Output and CLI

- [x] 2.1 Language-neutral JSON (sorted, deterministic) and Markdown report in de and en - unit tests (determinism, both languages have the same structure)
- [x] 2.2 `pqc-inventory diff OLD NEW [-o DIR] [--json] [--lang]` dispatched from `cli.py`, exit codes 0/1/2 - unit tests through `python3 -m pqcinv diff`
- [x] 2.3 End-to-end on real scans: two `keys` scans of a fixture directory before and after adding a weak key (unit test) and the same in `tests/distro/in-container.sh` for every distribution
- [x] 2.4 README section "Scans vergleichen"

## 3. Roadmap

- [x] 3.1 Update the ROADMAP.md row of 0006 (status + evidence)
