## ADDED Requirements

### Requirement: SARIF rules reference CWE
Every SARIF rule that corresponds to a weakness class SHALL reference its CWE entries through relationships to the CWE taxonomy of the run and SHALL carry the tag `external/cwe/cwe-N` for each of them. Rule ids SHALL NOT change.

#### Scenario: World-readable key
- GIVEN a world-readable 1024-bit RSA private key at /srv/weak.key
- WHEN findings.sarif is written
- THEN rule `pqc/world-readable-private-key` has a relationship to taxon `732` of the CWE taxonomy and the tag `external/cwe/cwe-732`

#### Scenario: Quantum-vulnerable key exchange
- GIVEN a TLS service on 0.0.0.0:443 that negotiates X25519 without ML-KEM
- WHEN findings.sarif is written
- THEN rule `pqc/classical-kex-exposed` references CWE-327 and the CWE taxonomy contains taxon `327` with MITRE's name

#### Scenario: Every rule is mapped or listed as without weakness
- GIVEN any SARIF rule
- WHEN the mapping table is inspected
- THEN the rule maps to at least one CWE entry, unless it is the embedded-symmetric-crypto rule or the fallback rule

### Requirement: SARIF CWE taxonomy content
`run.taxonomies` SHALL hold one tool component named `CWE` from MITRE with its catalogue version, containing exactly the CWE entries referenced by the run's rules, sorted by number, with MITRE's names regardless of `--lang`. A run whose rules reference no CWE SHALL have no taxonomy.

#### Scenario: Only referenced entries
- WHEN findings.sarif is written
- THEN every taxon of the CWE taxonomy is referenced by at least one rule of the run and every relationship index points at the taxon with the same id

#### Scenario: Language
- WHEN the same inventory is written with --lang de and with --lang en
- THEN the CWE taxonomies and the rule relationships are identical

#### Scenario: No mapped rule
- GIVEN an inventory without prioritised findings
- WHEN findings.sarif is written
- THEN the run has no `taxonomies`
