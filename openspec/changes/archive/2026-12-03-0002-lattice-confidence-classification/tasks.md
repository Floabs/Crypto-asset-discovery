# Tasks

## 1. Classification

- [x] 1.1 Add `basis`/`advisory` to every classification result; tag ML-KEM/ML-DSA/hybrids (module lattice), FN-DSA/NTRU (NTRU lattice), FrodoKEM (unstructured), SLH-DSA/LMS/XMSS (hash), HQC/BIKE/McEliece (code) - unit tests in `tests/unit/test_lattice_confidence.py`
- [x] 1.2 Correct CNSA 2.0 flags (SLH-DSA, FN-DSA, code-based, Frodo, NTRU false; LMS/XMSS true) - unit tests
- [x] 1.3 Update recommendations (highest level, crypto-agility, hash-based for long-lived signatures) without `"; "` so the report does not truncate them - unit tests

## 2. Prioritisation

- [x] 2.1 P4 for pure structured-lattice PQC below level 5; P4 for CA-store / >2035 certificates signed only with structured-lattice schemes; P1 rules unchanged - unit tests
- [x] 2.2 Library `pqc_capable` from basis; `pq_basis` per library and finding - unit tests

## 3. Output

- [x] 3.1 CBOM properties `pqc:math_basis`, `pqc:advisory`, `pqc:pq_basis`; CSV column `pq_basis`; summary `by_pq_basis` - unit tests
- [x] 3.2 Report: "PQC-Vertrauenslage" block, *Basis* column, basis legend, NSA 2026-12-02 note - unit tests
- [x] 3.3 Smoke scan on a Debian-family host (`python3 -m pqcinv --fast --no-probe --skip binaries,secrets,sbom`) completes, exit 0
- [x] 3.4 Docs: `docs/pqc-vertrauenslage.md` with sources, README classification section

## 4. Roadmap

- [x] 4.1 Update the ROADMAP.md row of 0002 (status + evidence)
