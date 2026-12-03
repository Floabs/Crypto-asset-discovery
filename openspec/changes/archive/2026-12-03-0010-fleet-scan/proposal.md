## Why

pqc-inventory scans one host. A post-quantum migration is planned for a fleet: the questions an operator asks are
"which weak keys, certificates and protocol settings exist on how many of our machines, and where do we start?".
Today that means opening one report per host and adding up by hand. A shared CA certificate or a fleet-wide sshd
setting appears once per host, so the real priorities (one fix that clears 40 hosts) are invisible.

The maintainer decided (2026-12-03) to ship this offline first: merge finished scans into one CBOM and one report.
Running the scan on many hosts over SSH is a separate change (0016-fleet-ssh-runner) that feeds this merge.

## What Changes

- New subcommand `pqc-inventory merge SCAN [SCAN ...] [-o DIR] [--name NAME] [--lang de|en]`. A SCAN is a scan
  output directory, a CBOM file, or a directory whose immediate subdirectories are scan output directories (the
  layout a collection step produces). Nothing on the merging host is scanned.
- Writes into DIR: `cbom.cdx.json` (one CycloneDX 1.6 CBOM for the whole fleet), `report.md` (fleet report, German
  or English) and `summary.json` (language-neutral counts per host and for the fleet).
- **Per-host provenance**: every host becomes an operating-system component with its scan metadata; every merged
  component records the hosts it was found on (dependencies from each host, `pqc:hosts`, evidence locations
  prefixed with the host as `host:/path`).
- **Dedupe**: a component that is identical on several hosts (same bom-ref and same content) appears once.
  Same bom-ref with different content (a config path with different settings, a library in another version) stays
  separate per variant. Algorithms are merged by name.
- **Fleet priorities**: the report ranks findings by priority, then by the number of affected hosts, and shows a host
  table, algorithms and libraries across the fleet.
- Caveats in report and summary: the same input given twice (skipped), two scans with the same host name, different
  tool versions, scans with and without root, algorithms classified differently on different hosts.
- Exit codes like `diff`: 0 merged without P1 finding, 1 merged and at least one P1 finding in the fleet, 2 usage or
  input error (missing file, not JSON, not a pqc-inventory CBOM, a merged fleet CBOM as input, output directory
  equal to an input).

## Capabilities

### Modified Capabilities
- `inventory-output`: fleet merge (subcommand, inputs, dedupe and provenance, outputs, caveats, exit codes,
  robustness against untrusted input).

## Impact

- Code: new `pqcinv/merge.py`; `pqcinv/cli.py` dispatches `merge` before the scan parser (two lines next to the
  `diff` dispatch, so parallel work on the scan parser does not conflict). English texts in `pqcinv/i18n.py` (UI).
  Tests `tests/unit/test_merge.py`; distro E2E: merge inside every container (`tests/distro/in-container.sh`) and
  host + image scan on the runner (`tests/distro/run.sh`), each merged CBOM validated strictly. README section.
- Distributions: all (reads JSON files, no host interaction).
- Invariants: (1) read-only - reads the given files, writes only into the output directory, refuses an output
  directory that is one of the inputs. (2) no secret material - copies components of pqc-inventory CBOMs, which hold
  none; nothing is added but host metadata and counts. (3) deterministic and offline - a pure function of the inputs:
  order of the arguments does not matter, serial number derived from the inputs, timestamp = newest scan, no network.
  (4) standard library only. (5) every finding keeps its priority reason; the report names where each one was
  found. (6) unaffected.

## Out of scope

- Running scans remotely or collecting outputs (0016-fleet-ssh-runner).
- Merging CBOMs of other tools (rejected as input error: without pqc properties a fleet priority list is
  meaningless) and merging merged fleet CBOMs (hierarchical fleets).
- Fleet versions of findings.csv, findings.sarif and report.html, and a fleet trend view. `pqc-inventory diff` reads
  two merged fleet CBOMs like any CycloneDX file; a dedicated fleet diff is not part of this change.
- Picking the "newest scan per host" automatically: two scans with the same host name are kept and flagged, because
  cloned machines often share a host name.
