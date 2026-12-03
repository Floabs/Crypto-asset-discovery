## Context

Every scan writes a CycloneDX 1.6 CBOM. Finding `bom-ref`s are `kind:sha1(key)[:12]` with a key chosen per scanner
(`pqcinv/core.py` `Inventory.add`): certificates by fingerprint, keys by path + public key, protocols and configs by
name + path, binaries by path, secrets by path + line + rule. Algorithms are `algo:<name>`, libraries
`lib:<name>`. Status (`pqc:status`) is a language-neutral code; priority (`pqc:priority`) is a label whose first
token is `P1`..`P4` or `OK`.

## Decisions

1. **CBOM as the only input.** It holds status, priority, reason, algorithms, evidence and host metadata. findings.csv
   and report.md are derived and language-dependent. Accepting a scan directory or a CBOM file covers both the
   "two output folders" and the "two archived CBOMs" use case.
2. **Two-stage matching.** Stage 1 by `bom-ref` (stable across runs because the keys are content based). Stage 2 pairs
   leftovers by `(kind, first evidence location)` only when that location holds exactly one finding of that kind in
   each whole scan (not just among the leftovers, so a swapped CA inside a bundle is never a "replacement") -
   that turns a renewed certificate or a rotated key into a *replacement* instead of "removed + new". Ambiguous
   groups (a CA bundle with hundreds of certificates at one path) stay unpaired rather than guessed.
3. **Risk order = (priority, status).** Priority is the migration urgency the scan already computed, so it ranks
   first; status breaks ties (vulnerable -> broken at the same priority is still worse). Severity: P1=4 .. P4=1,
   OK/none=0; status broken 5, vulnerable 4, legacy 3, unknown 2, hybrid 1, safe 0.
4. **Regression definition.** Worse risk on a matched finding, or a new P1/P2 finding. New P3/P4 findings are listed
   but do not fail: installing software legitimately adds quantum-vulnerable material, and gating on that would make
   the exit code useless in CI. Algorithms and libraries never count as regressions: their risk materialises only in
   findings, and counting supported-but-unused algorithms would be noise.
5. **Exit codes like diff(1).** 0/1/2 = clean/regression/trouble. argparse already exits 2 on usage errors, so input
   errors reuse it. The scan's own "2 = P1 present" is a different command, so no clash in a single invocation.
6. **Subcommand dispatch before the scan parser.** `cli.main` checks `argv[0] == "diff"` and hands the rest to
   `pqcinv.diff.main`. No argparse subparsers: that would restructure the scan parser that 0005 (report i18n) is
   rewriting in parallel, and it would make `diff` a reserved positional for the scan forever anyway.
7. **Own small message catalogue (de, en).** The diff report has its own fixed texts. 0005 introduces `pqcinv/i18n.py`
   with German text as message id; until both slices are merged the diff keeps a self-contained catalogue keyed by
   short ids with German and English text, so `--lang` works on its own and neither slice blocks the other. Folding
   it into `i18n.py` later is a mechanical follow-up. Default `de`, like the scan. After 0005 merged first, priority reasons from the CBOM are translated
   through `i18n.Translator.text` in the English Markdown; the diff's own texts stay in its catalogue.
8. **Determinism.** Findings sorted by (regression first, severity desc, change type, kind, name, location, ref);
   JSON written with `sort_keys`; no timestamp of the diff run itself - the two scan timestamps are reported instead.
   Same invocation, same bytes. The input paths are echoed as given (`source`), so `a/` and `/abs/a` differ only there.
9. **Compared attributes** for "changed": status, priority, key/signature algorithm, key size, kex/auth/cipher/mac
   lists, PQC basis, flags, used-by, exposure, certificate expiry, and the set of algorithm refs a finding depends on.
   Free-text details (`pqc:details`, raw names) are not compared: they change with tool output formatting and would
   drown real changes. `pqc:flags` and `pqc:protection` are fixed scanner texts (German in the CBOM, also after
   0005, which translates only at render time); a reworded flag between tool versions shows as "changed", which the
   tool-version caveat explains. Every changed attribute carries its old and new value (`attribute_values`).
12. **Untrusted input.** A CBOM may come from another host. Every value is escaped before it reaches Markdown (one
    line, no control characters, no HTML, no links/images, no table breaks), and a structurally broken BOM (wrong
    field types, excessive nesting) is an input error (exit 2), never a crash that would read as exit 1.
10. **Caveats instead of refusal.** Different host name, different `scan:root`, different pqc-inventory version and a
    reversed time order (NEW older than OLD) are reported as caveats; the diff still runs.
11. **No new external tools** - nothing to fall back from.

## Risks

- A scanner change that alters a `bom-ref` key would show findings as removed + new after an upgrade. Mitigation: the
  tool-version caveat, and stage-2 location pairing catches most single-finding cases.
- Large inventories produce long Markdown on stdout. `-o` writes files; the JSON is the machine interface.
