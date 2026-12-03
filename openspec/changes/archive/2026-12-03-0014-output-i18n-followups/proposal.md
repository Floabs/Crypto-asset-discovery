## Why

0005 made report.md, CSV values, SARIF and the console bilingual but left two gaps on purpose:

- The CBOM's human-readable properties (`pqc:recommendation`, `pqc:priority_reason`, `pqc:flags`, ...) are German
  only. Tools that consume the CBOM outside German-speaking teams (dashboards, ticket generators, Dependency-Track)
  show German text even when the operator ran the scan with `--lang en`.
- The language is always chosen explicitly. People who want "whatever my terminal speaks" have to wrap the tool.

## What Changes

- **English CBOM text layer.** For every human-readable German property the CBOM carries, the scan also writes an
  English sibling with the suffix `_en`: `pqc:status_en`, `pqc:priority_en`, `pqc:priority_reason_en`,
  `pqc:recommendation_en`, `pqc:advisory_en`, `pqc:flags_en`, `pqc:purpose_en`, `pqc:role_en`,
  `pqc:protection_en`, and `pqc:name_en` for names the scanners compose (protocol, config, secret entries).
  The existing German properties keep their names and values. The siblings are written for every `--lang`, so the
  CBOM stays byte-for-byte language-neutral (requirement from 0005).
- **`--lang auto`** for `pqc-inventory`, `pqc-inventory diff` and `pqc-inventory merge`: the language is taken from
  the environment (`LANGUAGE`, `LC_ALL`, `LC_MESSAGES`, `LANG`, gettext precedence); German locales give `de`,
  everything else (including `C`/`POSIX` and unset) gives `en`. The default stays `de` and independent of the
  environment, so existing runs are unchanged.
- **Fleet merge** ignores the `_en` siblings when it decides whether two hosts hold the same component, so a fleet
  with scans from before and after this change does not split every finding into two variants.

## Capabilities

### New Capabilities
- (none)

### Modified Capabilities
- `inventory-output`: "Report language switch" gains `auto`; "Language-neutral machine output" names the English
  text layer; new requirement "English CBOM text layer"; "Fleet dedupe" ignores the text layer;
  "Comparison output" and "Fleet report" accept `auto`.

## Impact

- Code: `pqcinv/i18n.py` (`resolve_lang`, `LANG_CHOICES`), `pqcinv/output.py` (`_en` properties in `build_cbom`),
  `pqcinv/cli.py`, `pqcinv/diff.py`, `pqcinv/merge.py` (`--lang auto`; merge identity without `_en`).
- Tests: `tests/unit/test_i18n.py` (resolution rules, CBOM text layer, language neutrality incl. `auto`, CLI e2e),
  `tests/unit/test_merge.py` (mixed-version fleet).
- Docs: README (CBOM properties, `--lang auto`), ROADMAP row.
- Distributions: all (pure output logic).
- Invariants: (1) read-only and (2) no secret material untouched: the siblings translate fixed texts only, values
  from the host pass through unchanged exactly as in report.md. (3) deterministic: the CBOM does not depend on
  `--lang` or the environment; only `auto` reads the environment, and only for human-readable output, which is
  opt-in and documented. (4) stdlib only. (5) CBOM stays CycloneDX 1.6 valid (properties are free name/value pairs).
- Compatibility: additive. Existing property names and values unchanged; diff ignores the new properties
  (they are not compared fields), so diffs across the version boundary report no changes caused by them.

## Out of scope

- Renaming `pqc:status_de` or switching the German properties to English (would break consumers).
- English keys/values in summary.json (keys are already English codes).
- Free text from tools and host data (tool versions, exception messages, details JSON): passes through as before.
- Making diff/merge reports read the `_en` siblings instead of translating via the catalogue (same result for
  scans of the same version; nice-to-have for scans from newer versions).
