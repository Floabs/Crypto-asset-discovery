# Tasks

## 1. Text layer

- [ ] 1.1 `pqcinv/i18n.py`: `Translator` (exact, templates, compound split, fallback), English catalogue for output.py, cli.py, core.py, classifier labels/recommendations/advisories and scanner texts - unit tests in `tests/unit/test_i18n.py`
- [ ] 1.2 Catalogue coverage test: every user-facing German literal (AST) and every classifier recommendation/advisory for an algorithm corpus has an English entry; no stale entries - unit tests

## 2. Output

- [ ] 2.1 `output.py`: report.md and findings.csv rendered through the translator; priority reasons marked `N_()`; CBOM and summary.json unchanged - unit tests (structure parity de/en, no German in en report, de report unchanged)
- [ ] 2.2 `core.py`: `Context.lang`, console log and notes translated - unit tests
- [ ] 2.3 `cli.py`: `--lang {de,en}` (default de), help and final console summary localised - CLI e2e tests (`--lang en` outputs, CBOM/summary language-neutral, `--lang fr` rejected, `--lang en --help`)

## 3. Verification and docs

- [ ] 3.1 Full suite `python3 -m pytest -q`; real scan with `--lang en` on a Debian-family host, report reviewed for leftover German; de report diffed against the pre-change report
- [ ] 3.2 Independent review gates (correctness, security, spec compliance) and an end-to-end CLI run by a fresh agent; findings fixed
- [ ] 3.3 README: `--lang` usage

## 4. Roadmap

- [ ] 4.1 Update the ROADMAP.md row of 0005 (status + evidence)
