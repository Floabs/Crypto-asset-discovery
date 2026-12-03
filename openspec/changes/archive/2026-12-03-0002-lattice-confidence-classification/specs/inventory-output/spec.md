## ADDED Requirements

### Requirement: PQC basis in output
The CBOM SHALL carry `pqc:math_basis` and, when present, `pqc:advisory` on every algorithm component and `pqc:pq_basis` on findings that use PQC. findings.csv SHALL end with a `pq_basis` column, summary.json SHALL contain `by_pq_basis`, and report.md SHALL contain a "PQC-Vertrauenslage" block in the summary, a *Basis* column in the algorithms-in-use table and a legend of the bases in the methodology section that references `docs/pqc-vertrauenslage.md`.

#### Scenario: Lattice and hash findings
- GIVEN one finding using ML-KEM-768 and one using XMSS
- WHEN the outputs are written
- THEN summary.json counts one lattice-module and one hash finding and the CBOM algorithm ML-KEM-768 has `pqc:math_basis` lattice-module

#### Scenario: No PQC on host
- GIVEN a host whose findings use only RSA/ECC
- WHEN report.md is written
- THEN the PQC-Vertrauenslage block states that RSA/ECC migration has priority
