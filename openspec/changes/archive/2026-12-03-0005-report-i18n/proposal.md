## Why

Every human-facing text pqc-inventory produces is German. Operators, auditors and code-scanning consumers outside
German-speaking teams cannot use report.md as is, and 0007 (SARIF/HTML) needs a language-aware text layer to build
on. The NSA advisory of 2026-12-02 makes the inventory the first step of a migration, so the report has to be
readable by whoever runs that migration.

## What Changes

- New CLI option `--lang {de,en}` (default `de`, so existing runs and scripts are unchanged).
- New stdlib-only text layer `pqcinv/i18n.py`: a gettext-style catalogue whose message ids are the German source
  strings and an English translation for each, plus pattern templates for strings with values
  (`"%d Krypto-Objekte in Dateien gefunden"`) and compound recommendations (`"...; ..."`).
- report.md is rendered completely in the chosen language: headings, table headers, fixed sentences, status,
  priority and basis labels, priority reasons, recommendations, advisories, flags, notes, purposes/roles and other
  fixed texts that scanners attach to findings. Tables keep the same columns and rows in every language.
- findings.csv: the human-readable values (priority and status labels, flags, priority reason) follow `--lang`;
  column names stay the English codes they already are.
- Console output (progress lines, notes, final summary) and `--help` follow `--lang`
  (`pqc-inventory --lang en --help`).
- cbom.cdx.json and summary.json stay **language-neutral**: identical for every `--lang` apart from the volatile
  fields they already have (serial number, timestamp, duration), so scans in different languages can be compared
  (0006 cbom-diff) and tools see stable keys.

## Capabilities

### New Capabilities
- (none)

### Modified Capabilities
- `inventory-output`: new requirement "Report language" (language switch, which outputs are localised, which stay
  language-neutral, fallback).

## Impact

- Code: new `pqcinv/i18n.py`; `pqcinv/output.py` (report, CSV), `pqcinv/cli.py` (`--lang`, help, console summary),
  `pqcinv/core.py` (`Context.lang`, translated console log/notes). Scanners and `pqcinv/classify.py` are **not**
  edited: their German texts are message ids that the catalogue translates at output time (this keeps 0009, which
  edits `scanners/configs.py` and `classify.py`, conflict-free).
- Tests: `tests/unit/test_i18n.py` (translator, catalogue coverage of every German literal that reaches the report,
  report structure parity de/en, language-neutral CBOM/summary, CLI e2e with `--lang en`).
- Docs: README (usage), ROADMAP row.
- Distributions: all (pure output logic, no host interaction).
- Invariants: (1) read-only and (2) no secret material are untouched: only fixed texts are translated, values
  (paths, names, hints) pass through unchanged. (3) deterministic and offline: the catalogue is static Python data,
  no locale lookups, no gettext .mo files, and the default does not depend on the environment's `LANG`, so the same
  command line yields the same report everywhere. (4) zero runtime dependencies: stdlib only. (5) the CBOM stays
  valid and byte-for-byte language-independent. (6) untouched.
- Compatibility: without `--lang` all outputs are unchanged (German).

## Out of scope

- Languages other than German and English (the catalogue format allows adding one later as a dict).
- Choosing the language from `LANG`/`LC_*` automatically (would make output depend on the environment; can be added
  later as an explicit `--lang auto`).
- Localising the CBOM's text properties (`pqc:status_de`, `pqc:recommendation`, `pqc:priority_reason` ...) and
  summary.json keys: they stay as they are for tool stability; an English CBOM text layer would be a separate change.
- commands.log command lines and raw tool outputs (audit trail, kept verbatim).
- docs/pqc-vertrauenslage.md (German background document, linked from both report languages).
