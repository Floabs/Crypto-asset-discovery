## Why

On 2026-11-30 Anthropic published a quasi-polynomial *quantum* algorithm for structured (module) lattice problems,
the hardness basis of ML-KEM (FIPS 203) and ML-DSA (FIPS 204). The expert group CIRG assesses it as far from
practical for the standardised parameters ("galactic"), with no classical improvement, but with a reduced asymptotic
margin and further improvements expected. It recommends the highest security level, cross-family hybrids and
crypto-agility. On 2026-12-02 the NSA advised an immediate acceleration of the CNSA 2.0 transition, starting with a
cryptographic inventory. An inventory that labels ML-KEM-768 and SLH-DSA identically as "safe" no longer gives the
operator what they need to act on that advice. Sources: `docs/pqc-vertrauenslage.md`.

## What Changes

- Every classified algorithm carries its **mathematical basis** (`lattice-module`, `lattice-ntru`,
  `lattice-unstructured`, `hash`, `code`, `classical`, `symmetric`) and an optional **advisory** text.
- Structured-lattice PQC and hybrids with it keep their status (safe / hybrid) but get a lattice advisory;
  hash- and code-based schemes get a positive advisory (not affected, preferred for long-lived signatures).
- New P4 reasons: pure structured-lattice PQC below NIST level 5; long-lived (CA store or valid beyond 2035)
  certificates signed only with a structured-lattice scheme.
- Recommendations name ML-KEM-1024 / ML-DSA-87, crypto-agility, SLH-DSA for long-lived signatures and LMS/XMSS for firmware.
- CNSA 2.0 flag corrected: SLH-DSA, FN-DSA, HQC, FrodoKEM, Classic McEliece, NTRU are not CNSA 2.0; LMS/XMSS are.
- Recognise FrodoKEM, NTRU/sNTRUP, HQC, BIKE, Classic McEliece as separate algorithms.
- Library "PQC capable" counts any lattice-, hash- or code-based scheme.
- Output: CBOM properties `pqc:math_basis`, `pqc:advisory` (algorithms) and `pqc:pq_basis` (findings); CSV column
  `pq_basis` (appended last); summary `by_pq_basis`; report "PQC-Vertrauenslage" block, *Basis* column, basis legend.

## Capabilities

### Modified Capabilities
- `quantum-risk-classification`: basis + advisory, CNSA 2.0 correction, lattice priority reasons, recommendations.
- `inventory-output`: new CBOM properties, CSV column, summary counts and report section.

## Impact

- Code: `pqcinv/classify.py`, `pqcinv/output.py`; docs `README.md`, `docs/pqc-vertrauenslage.md`; tests `tests/unit/test_lattice_confidence.py`.
- Distributions: all (pure classification/output logic, no host interaction).
- Invariants: (3) deterministic and offline stays intact - the assessment is a fixed rule in code, no lookups at
  runtime. (5) the CBOM stays valid: only `properties` name/value pairs are added; every new priority names its reason.
  (1), (2), (4), (6) are untouched (no new tools, no host access, no secret handling).
- Compatibility: statuses are unchanged, so exit codes and P1-P3 do not shift; some findings move from OK to P4 and
  some CNSA 2.0 flags flip to false (correction). CSV consumers get one extra trailing column.

## Out of scope

- A new status value or downgrading ML-KEM/ML-DSA (no practical attack; would distort priorities against RSA/ECC).
- Updating the rule automatically from online sources (violates invariant 3).
- Detecting composite/hybrid *signatures* in X.509 (separate slice if needed).
