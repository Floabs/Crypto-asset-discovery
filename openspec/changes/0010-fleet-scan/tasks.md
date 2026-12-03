# Tasks

## 1. Merge core

- [x] 1.1 `pqcinv/merge.py`: resolve inputs (file, scan directory, parent directory), load with the 0006 loader, reject non-pqc-inventory and fleet CBOMs, type-check every field read (exit 2) - unit tests in `tests/unit/test_merge.py`
- [x] 1.2 Host ordering, labels, duplicate inputs and duplicate host names - unit tests (argument order, `name#2`, same input twice)
- [x] 1.3 Dedupe by (bom-ref, content), variants with `@label`, algorithms merged by name with worst status, provenance (host components, dependencies, `pqc:hosts`, prefixed locations), unique refs, mapped dependencies - unit tests

## 2. Output and CLI

- [x] 2.1 Merged CBOM metadata (platform component, deterministic serial and timestamp), summary.json - unit tests (CycloneDX 1.6 strict validation, byte-identical across runs and argument orders)
- [x] 2.2 report.md in de and en (overview, caveats, hosts, fleet priorities, algorithms, libraries), texts in `pqcinv/i18n.py` - unit tests (structure parity, escaping of hostile values)
- [x] 2.3 `pqc-inventory merge SCAN... [-o DIR] [--name] [--lang]` dispatched from `cli.py`, exit codes 0/1/2, output directory guard - unit tests through `python3 -m pqcinv merge`
- [x] 2.4 End-to-end on real scans (unit test with two `keys` scans) and in `tests/distro/` (merge inside every container, host + image scan on the runner, merged CBOMs validated)
- [x] 2.5 README section "Mehrere Hosts zusammenfuehren"

## 3. Roadmap

- [ ] 3.1 Update the ROADMAP.md row of 0010 (status + evidence)
