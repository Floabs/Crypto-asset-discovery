# Tasks

## 1. English CBOM text layer

- [x] 1.1 `output.py`: `_en` siblings in `build_cbom` (status, priority, priority_reason, recommendation, advisory, flags, purpose, role, protection, composed names) - unit tests (values equal the English report texts, sibling present iff German property present, CBOM still language-neutral and schema-valid)
- [x] 1.2 `merge.py`: identity without `_en` properties - unit test (fleet with a pre-0014 scan and a 0014 scan of the same host state yields no extra variants and no algorithm conflicts)

## 2. `--lang auto`

- [x] 2.1 `i18n.py`: `resolve_lang`, `LANG_CHOICES` - unit tests (LC_ALL over LANG, LANGUAGE list, C/POSIX ignores LANGUAGE, unset, unsupported, codeset/modifier)
- [x] 2.2 `cli.py`, `diff.py`, `merge.py`: accept `auto`, resolve before `--help` and after parsing, scan logs the chosen language - CLI e2e tests

## 3. Verification and docs

- [x] 3.1 Full suite, lint, `openspec validate --strict`; real scan checked for German leftovers in `_en` properties
- [x] 3.2 README: CBOM text layer, `--lang auto`

## 4. Roadmap

- [x] 4.1 Update the ROADMAP.md row of 0014 (status + evidence)
