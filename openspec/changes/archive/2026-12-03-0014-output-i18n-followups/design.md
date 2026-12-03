## Context

0005 introduced `pqcinv/i18n.py` (German message ids, English catalogue, `Translator.text` at output time) and
decided that cbom.cdx.json and summary.json are language-neutral. The CBOM's text properties therefore stayed
German. 0005 also refused to read `LANG` implicitly (invariant 3) and suggested an explicit `--lang auto`.

## Goals / Non-Goals

**Goals:** CBOM consumers get English texts without parsing German; CBOM stays identical for every `--lang`;
`--lang auto` with predictable rules in all three commands; mixed-version fleets merge cleanly.

**Non-Goals:** more languages; changing existing property names/values; English summary.json.

## Decisions

### D1: Siblings with suffix `_en`, always written
Each human-readable German property `pqc:X` gets `pqc:X_en` next to it, written whenever `pqc:X` is written,
regardless of `--lang`. Consumers pick `pqc:X_en` and fall back to `pqc:X`.
*Alternatives:* (a) switch the existing properties to English - breaking for every consumer and for 0006 diffs
across the version boundary; (b) follow `--lang` - would make the CBOM language-dependent, breaking the 0005
requirement and cross-language diffs; (c) a separate `pqc:i18n` JSON blob - harder for CBOM tools that list
properties as flat name/value pairs. *Cost:* CBOM grows by roughly 10 % on a typical host.

Covered properties: `status` (from the German status label, as `pqc:status_de` already is), `priority`,
`priority_reason`, `recommendation`, `advisory`, `flags` (translated per flag, joined with "; " like the German one),
`purpose`, `role`, `protection`, and `name` for the kinds whose names the scanners compose (`GENERATED_NAMES` in
output.py: protocol, config, secret). Not covered: identifiers and host data (paths, CNs, `pqc:used_by`,
`pqc:details`, `pqc:detection`, hints), which the report does not translate either.

### D2: Same translator, same fallback as the report
The values come from `Translator("en").text`, i.e. exactly what report.md shows with `--lang en`. Untranslated text
falls back to German (as in the report); the 0005 coverage test already guarantees an entry for every fixed text
that can reach these fields. Values longer than 1024 characters are copied unchanged (the template regexes are not
meant for long host data; same reasoning as merge's `MAX_TRANSLATE`).

### D3: `--lang auto` resolution (gettext order, English fallback)
`resolve_lang("auto", env)`: the effective locale is the first non-empty of `LC_ALL`, `LC_MESSAGES`, `LANG`. If it is
unset, `C` or `POSIX` (any codeset, e.g. `C.UTF-8`), the result is `en` and `LANGUAGE` is ignored (as gettext does).
Otherwise the first entry of the colon-separated `LANGUAGE` whose language part is supported wins, then the effective
locale's language part (`de_AT.UTF-8@euro` -> `de`). Anything unsupported -> `en`.
*Why English fallback:* the alternative is German (the default); a French or Japanese locale is far more likely to be
read by someone who reads English. *Determinism:* only human-readable output can depend on the environment, and only
when the user asked for it; machine output is unaffected (D1). The default stays `de`.

`auto` is resolved before the parser is built (so `--help` uses it) and once more after parsing; downstream code only
ever sees `de` or `en`. The scan logs the chosen language once on the console.

### D4: Merge identity ignores the text layer
`merge` decides "same component" by comparing the body without evidence. `_en` siblings are derived from the German
properties, so they carry no extra identity; they are dropped from the comparison key but kept in the body. The body
of the first host (sorted, order-independent as before) is written, so in a mixed fleet a component may lack the
siblings when the first host ran an older version.

## Risks / Trade-offs

- [Consumers expect only German text] -> unaffected, the German properties are unchanged.
- [A future German text without translation lands in `_en` in German] -> same as report.md, guarded by the 0005
  coverage test.
- [`auto` makes the report depend on the environment] -> opt-in, documented; CBOM/summary/SARIF ids are unaffected.
