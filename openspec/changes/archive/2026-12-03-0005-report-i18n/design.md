## Context

All user-facing text is German and spread over `output.py` (report scaffolding, priority reasons), `classify.py`
(status/basis labels, recommendations, advisories), the scanners (flags, notes, purposes, roles, details) and
`cli.py`/`core.py` (help, console). Change 0009 edits `classify.py` and `scanners/configs.py` in parallel, and 0007
will render SARIF/HTML from the same texts.

## Goals / Non-Goals

**Goals:** complete English report on demand; German output unchanged by default; one place that owns
translations; a test that fails when a new German text reaches the report without a translation.

**Non-Goals:** more languages now, environment-driven language selection, localised CBOM/summary.json.

## Decisions

### D1: gettext-style catalogue with German message ids, translated at output time
`pqcinv/i18n.py` holds `EN = {german_msgid: english}`. Scanners and the classifier keep producing German text;
`output.py` translates when rendering. This is the gettext model (msgid = source-language string) without needing
`gettext` .mo compilation, so it stays a single stdlib-only Python file.
*Alternatives:* (a) message keys (`"flag.expired"`) in every scanner - cleaner long-term but touches every scanner
and `classify.py`, which 0009 edits right now; (b) stdlib `gettext` with .po/.mo - adds a build step and binary
artefacts for two languages. *Reversible:* moving to keys later only changes the dict's keys.

### D2: Two catalogues and a conservative lookup in `Translator.text()`
`EN` holds texts that scanners and the classifier produce; `UI` holds the report's and CLI's own fixed texts
(headings, column names) and is only used by `Translator()` calls in output.py/cli.py, never to match text from a
host. `text()` tries: 1. exact message id; 2. a compound text (`"; "`, `" / "`, `", "`) only if *every* piece is a
known id or neutral; 3. templates (`%s`/`%d` become anchored regexes, tried longest-first). Values captured by a
template (paths, user names, exception text, the visible prefix of a redacted secret) pass through unchanged, except
for templates in `ARG_IDS` whose argument is itself an id (`OpenPGP-%s`). If nothing matches, the original text is
returned. Identifiers (certificate CNs, key file names, keystore and binary names) are never translated; only the
names scanners compose for protocols and configurations are. These rules came out of the review gates: a CN such as
"CN=x, ja" or a secret prefix "nein..." must not be rewritten.

### D3: Coverage is enforced by tests, not at runtime
`tests/unit/test_i18n.py` collects, by AST, every string literal that flows into a user-facing field (`ctx.note`,
`ctx.log`, `flags`, `purpose`, `role`, `detail`, `details`, `protection`, `service`, `rule`, asset names,
`PATH_HINTS`, `CRYPTO_LIBS`, secret rule names, the `hint()`/`redact()` helpers, priority reasons in output.py,
`t()` calls in output.py/cli.py) plus every recommendation/advisory the classifier returns for a corpus of ~130
algorithm names, and asserts each is either translated in `EN` or listed in `NEUTRAL` (product, standard and
algorithm names that are the same in English - an explicit ledger, so "forgotten" and "nothing to translate" are
distinguishable). A parallel change that adds a German text without a translation fails CI with a message naming the
text and file; the fix is one dict entry. A reverse check reports catalogue entries no code produces any more. The
runtime stays silent (fallback = German) so a missing entry never breaks a scan.

### D4: Machine-readable outputs are language-neutral
cbom.cdx.json and summary.json do not depend on `--lang` (test: equal after removing serialNumber, timestamp,
seconds). Rationale: stable keys for tools, scans comparable across languages (0006), and the CBOM's German
`pqc:status_de` property is already explicitly named as German. findings.csv values are localised because the CSV is
read by people in spreadsheets; its column names are already language-neutral codes.

### D5: Default `de`, explicit switch only
Invariant 3 (deterministic): output must not change with the caller's locale. `--lang` is parsed before the rest
of argparse is built so `--help` is printed in the requested language.

### D6: Report structure is identical across languages
Translation happens only inside cells and sentences. A test renders the same inventory in both languages and checks
that the line count and the number of table columns per line match - so 0007 can rely on one structure.

### D7: Emojis, algorithm names, standard names and code spans are not translated
`ML-KEM-1024`, `FIPS 203`, `CNSA 2.0`, `Harvest-now-decrypt-later` (an established English term already) stay.

## Pre-existing issues found during verification (not changed here)

- CBOM not run-to-run deterministic: the primitive of a bare `RSA` algorithm entry depends on set iteration order
  (`PYTHONHASHSEED`), and the runtime module can see the scanner's own `openssl` child. The CLI test pins the hash
  seed so it tests language neutrality only. Needs its own bug fix (invariant 3).
- CBOM text properties stay German (`pqc:recommendation`, `pqc:status_de`), by D4.

## Risks / Trade-offs

- [Parallel changes add German texts] -> D3 test names the missing msgid; the fix is one dict entry.
- [Free text from external tools (exception messages, tool versions)] -> passes through untranslated by design.
- [Message ids are long German sentences] -> acceptable for ~300 entries; tests guard typos (a msgid that matches
  no literal in the code is reported as stale - this already caught a source spelling `Quanten-angreifer`).
- [Real scans contain texts the fixture misses] -> a full scan of a Debian-family host with `--lang en` was
  grepped for German words; the two misses it found (home-directory attribution, linked library names) became
  collector rules and fixture rows.
