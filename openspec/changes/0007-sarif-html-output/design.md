## Context

After 0005 every human-facing text goes through `pqcinv/i18n.py` (`Translator`), report.md is built by
`output.build_report` as a list of Markdown lines and findings carry `priority` (0-4) and a German
`priority_reason` set by `output.prioritize`. 0006 (cbom-diff) edits `cli.py`/`core.py` and 0008
(container-image-scan) edits `core.py` and the scanners in parallel, so this change keeps out of them.

## Goals / Non-Goals

**Goals:** SARIF that validates against the official 2.1.0 schema and that GitHub code scanning accepts; stable rule
ids and fingerprints so dashboards can track a finding across scans and languages; one HTML file that opens anywhere,
loads nothing and cannot be turned into a script injection by a hostile file name or certificate subject.

**Non-Goals:** a second, independently maintained report layout; network features; CWE taxonomy.

## Decisions

### D1: SARIF rule = priority reason, with an explicit id table
Each `priority_reason` that `prioritize()` can assign gets a rule with a stable kebab-case id under `pqc/`
(`pqc/world-readable-private-key`, `pqc/classical-kex-exposed` ...) and a default priority, in `sarif.RULES`.
Reasons are German message ids, so they cannot be ids themselves (they would change when wording changes and are not
language-neutral). A unit test parses `prioritize()` and fails when a reason has no rule, so 0006/0008 cannot add a
reason silently. An unknown reason at runtime falls back to `pqc/other` with the reason as message, never failing the
scan. *Alternative:* one rule per algorithm family - finer, but the same algorithm is P1 on a reachable service and
P4 in a CA store; the reason is what the operator acts on. *Reversible:* ids are data in one table.

### D2: Level and severity from the priority
P1/P2 -> `error`, P3 -> `warning`, P4 -> `note`; findings with priority 0 (OK) are not results. Rules carry
`properties.security-severity` (GitHub: P1 9.5 critical, P2 7.5 high, P3 5.0 medium, P4 2.0 low) for their default
priority and `tags` `security`, `cryptography`, `post-quantum`. Each result also records `priority`, `status`,
`kind`, `algorithms` and `pq_basis` as language-neutral properties.

### D3: Locations relative to HOSTROOT
`artifactLocation.uri` is the absolute host path without the leading slash, percent-encoded (surrogate-escaped bytes
of non-UTF-8 file names are encoded as their original bytes), with `uriBaseId: "HOSTROOT"` and
`run.originalUriBaseIds.HOSTROOT = file:///`. This is the SARIF way to express "paths on the scanned machine" and
keeps uris relative, which code-scanning services expect. Secrets get `region.startLine`. Findings without a file
(live handshakes, the OpenSSL system policy) get a `logicalLocation` with their name. *Trade-off:* GitHub code scanning
shows file-less results only in the alert list, not on a file; the alternative (inventing a file) would be wrong.

### D4: Fingerprints and ordering
`partialFingerprints["pqcInventoryFinding/v1"]` = SHA-256 over the finding's deduplication key from
`Inventory.add` (kind/name/path, or the scanner's finer key: certificate, SSH or PGP fingerprint, SPKI, secret line),
independent of language, priority and wording. (Review gate: kind/path/name alone merged two secrets in one file and
two keys in one PEM bundle.) Results are sorted by priority, rule id, uri, line and fingerprint, rules by id, so two
scans of the same host yield the same file apart from timestamps.

### D5: SARIF texts follow --lang, structure does not
`message.text`, rule descriptions and notifications are rendered with the run's `Translator`; `run.language` is
`de-DE` or `en-US`. Everything a machine keys on (ids, levels, uris, fingerprints, properties) is identical in both
languages; a test compares the two after removing the text fields.

### D6: No secret material in SARIF
Results never carry `snippet`, `contextRegion` or the redacted hint of a secret: SARIF files are uploaded to shared
dashboards, so they get less than report.md. Rule, file and line are enough to act.

### D7: HTML = report.md rendered by a minimal, closed Markdown renderer + a findings table
`html_report.build_html` takes the report.md text that `build_report` already produced and renders the subset of
Markdown that `build_report` emits (ATX headings, pipe tables with `\|` escapes, `- ` lists, paragraphs, `**bold**`,
`` `code` ``, `<br>` in table cells). It escapes every character with `html.escape` *before* applying the inline
rules, so the only tags in the output are the renderer's own. This guarantees that the HTML always has the same
content as report.md and inherits its structure parity across languages; no second layout to keep in sync.
*Alternative:* refactor `build_report` into a block model with two renderers - cleaner, but rewrites the 220-line
report in `output.py` that 0006 is likely to touch, for no user-visible gain today. *Reversible:* the renderer's
input can later become a block list without changing the HTML.
*Cost:* a literal `<br>` or `**` inside a host value (e.g. a file name) is rendered as a line break or bold, exactly as
any Markdown viewer would show report.md; it can never produce a tag or attribute of its own.

On top come a header with host and scan time, a table of contents, a priority summary (count per P1-P4/OK) and a
section "All findings" with every finding (priority, status, kind, name, path, algorithms, reason, flags) that can be
filtered by priority and free text and sorted by column. The table is plain HTML (works without JavaScript, prints
fully); the controls are hidden until the script runs.

### D8: Self-contained and locked down
No `src`, no `<link>`, no external `href` (only `#` anchors), no `url()`/`@import` in CSS, no web fonts (system font
stack), no images. A `Content-Security-Policy` meta tag allows only the inline style and script by their SHA-256
hash (`default-src 'none'`), so even a renderer bug could not execute injected script or load anything. Colours honour
`prefers-color-scheme` and a print stylesheet hides the controls.

### D9: File names and placement
`findings.sarif` (it holds findings, mirrors `findings.csv`) and `report.html` (mirrors `report.md`), always written;
both are cheap and an option would only add a way to forget them. Code lives in two new modules so `output.py`
stays untouched.

### D10: Hardening from the review gates
- Host values can contain any character `str.splitlines()` breaks on (`\r`, `\x0b`, `\x0c`, `\x1c`-`\x1e`, U+0085,
  U+2028/2029). `output._t` and the report's notes now flatten all of them to a space (`output.one_line`), and the
  HTML renderer splits only on `\n`; a file name can no longer add a heading, list item or row to report.md/.html.
- Output files are written with `errors="replace"` (cbom, report.md/.html, findings.sarif/.csv, summary.json,
  commands.log, raw/): a non-UTF-8 file name (surrogate-escaped) used to abort the whole scan in the CBOM dump
  (pre-existing).
- Secret findings are named after their rule, which is fixed text: `output.asset_name` now translates them too
  (the English HTML/CSV showed "Passwort-Zuweisung").
- HTML: print stylesheet (A4 landscape, no horizontal clipping, every column printed), a printed note when the table
  is filtered, status sorts by severity, sort affordance before the first click, `color-scheme`.
- Console warns when findings.sarif exceeds GitHub's 25,000 results per run; README names GitHub's limits and that it
  displays only results with a file.
- SARIF message texts escape `\`, `[` and `]` (SARIF 3.11.5) so a certificate CN cannot form an embedded link.

## Risks / Trade-offs

- [Large hosts produce tens of thousands of findings] -> the HTML table stays a static table (no virtual scrolling);
  tested at 5,000 rows, filtering stays instant in Chromium. SARIF size grows linearly, like the CSV.
- [Schema drift] -> the vendored schema is the OASIS errata 01 file, pinned by SHA-256 in the test.
- [New priority reasons from parallel changes] -> rule coverage test fails until a rule is added.

## Fallbacks

No new external tool. `jsonschema` is a test-only dependency (already pulled in by `cyclonedx-python-lib[json-validation]`
in `tests/requirements-unit.txt`); in CI a skipped schema test fails the run.
