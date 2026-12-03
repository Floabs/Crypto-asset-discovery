## Context

SARIF 2.1.0 models external classifications as taxonomies: `run.taxonomies[]` are `toolComponent` objects
with `taxa[]` (reportingDescriptors); a rule points at its taxa via `reportingDescriptor.relationships[]` whose
`target` is a `reportingDescriptorReference` (`id`, `index`, `toolComponent`). GitHub code scanning does not
read taxonomies for display; it derives an alert's CWE from rule tags of the form `external/cwe/cwe-N`
(the convention of CodeQL). Both are written so that standard SARIF consumers and GitHub agree.

## Decisions

### D1 - Mapping per rule, not per result
The priority reason (= rule) already decides what is wrong with a finding: e.g. a world-readable RSA key is
a permissions problem first (CWE-732), whatever its algorithm. Per-result taxa would duplicate the rule's
information on thousands of results. Results inherit the CWE through `ruleIndex`.

### D2 - No quantum CWE exists: CWE-327 and CWE-326
CWE has no entry for "vulnerable to a cryptographically relevant quantum computer". CWE-327 (Use of a Broken
or Risky Cryptographic Algorithm) covers algorithms that are broken or risky for the threat model, which is
how CNSA 2.0 and NIST IR 8547 treat RSA/ECC after the transition dates. Gaps in strength of otherwise sound
algorithms (AES-128 where CNSA 2.0 asks AES-256, ML-KEM-512 where the highest level is recommended) are
CWE-326 (Inadequate Encryption Strength). Mixed reasons (`legacy-or-cnsa2-gap`) carry both.

### D3 - Only referenced taxa, numeric ids
The taxonomy lists only the CWE entries the run's rules reference (as `rules` lists only used rules), sorted
numerically for determinism. Taxon ids are the bare number (`"327"`) as in the SARIF specification's CWE
example; `name` is `CWE-327`, `shortDescription` MITRE's name, `helpUri` the definition page. A run without
mapped rules has no `taxonomies` and no `supportedTaxonomies`.

### D4 - Relationship kind `relevant`
A pqc-inventory rule is narrower than a CWE class but not a strict subset in SARIF's sense for every case
(e.g. a world-readable plaintext secret is about both storage and permissions). `relevant` is SARIF's
default kind and claims no more than "related".

### D5 - CWE texts are not translated
CWE names are identifiers of the weakness in MITRE's catalogue; translating them would make them
unsearchable. They are the same in `--lang de` and `--lang en`; the language-neutrality requirement of 0007
still holds (only report texts follow `--lang`).

## Risks

- MITRE renames an entry: only display text changes; ids are stable. The version string documents which
  catalogue the names come from.
