## Why

A crypto inventory is not a one-off: a post-quantum migration runs over months, and every operator and auditor asks
the same follow-up questions after the second scan of a host. What did we migrate? What is new? Did anything get
worse? Today the only way to answer them is to compare two 1-2 MB CBOMs or two 200 KB reports by hand. A diff that
answers these questions deterministically, and that can fail a pipeline on a regression, turns the inventory into a
migration tracker. It is also the prerequisite for fleet scans (0010).

## What Changes

- New subcommand `pqc-inventory diff OLD NEW`: compares two scans. OLD and NEW are scan output directories (their
  `cbom.cdx.json` is used) or CBOM files. The scan command line stays unchanged.
- Findings are matched by their stable `bom-ref`; a finding that left and one that arrived at the same location with
  the same kind (renewed certificate, rotated key) are paired as a replacement when the pairing is unambiguous.
- Every matched finding is classified as improved (with a *migrated* mark when it moved from broken/vulnerable/legacy
  to hybrid/safe), regressed, changed (other compared attributes) or unchanged; the rest is new or removed.
  Algorithms (new, removed, reclassified) and libraries (new, removed, version or PQC capability changed) are listed too.
- A **regression** is a matched finding whose risk (priority first, then status) got worse, or a new finding with
  priority P1 or P2.
- Output: Markdown to stdout (default), the diff as JSON to stdout (`--json`), or both as `diff.md` and `diff.json`
  in a directory (`-o DIR`). `--lang de|en` selects the language of the Markdown; the JSON is language-neutral.
- Exit codes: 0 no regression, 1 at least one regression, 2 usage or input error (unreadable file, not a CycloneDX
  CBOM). The diff names caveats that make a comparison less meaningful: different host, different privileges,
  different tool version, NEW older than OLD.

## Capabilities

### Modified Capabilities
- `inventory-output`: scan comparison (subcommand, matching, classification, outputs, exit codes).

## Impact

- Code: new `pqcinv/diff.py`; `pqcinv/cli.py` dispatches `diff` before the scan parser runs (three lines, so the
  parallel 0005 `--lang` work on the scan parser does not conflict). Tests `tests/unit/test_diff.py`; distro E2E
  step in `tests/distro/in-container.sh`; README section.
- Distributions: all (reads two JSON files, no host interaction).
- Invariants: (1) read-only - the diff reads two files and writes only `diff.md`/`diff.json` into the directory given
  with `-o`. (2) no secret material - a CBOM holds no secrets and the diff only copies names, paths and properties from
  it. (3) deterministic and offline - pure function of the two inputs, sorted output, no timestamps of its own, no
  network. (4) standard library only. (5) every regression names the old and new priority/status and the new
  priority reason. (6) unaffected.

## Out of scope

- Comparing more than two scans or a time series (fleet/trend view belongs to 0010).
- Diffing CBOMs of other tools beyond what CycloneDX guarantees: they are compared by `bom-ref`, without pqc
  properties every finding is "unknown".
- A diff section inside the scan report, or diffing report.md/findings.csv directly (the CBOM carries everything).
- Translating finding texts beyond what the 0005 catalogue (`pqcinv/i18n.py`) covers: with `--lang en` priority
  reasons go through its Translator, unknown texts are shown as stored; diff.json keeps them as stored.
