# Roadmap

Curated index of pqc-inventory's work. Each row is one **slice** = one OpenSpec change
(`openspec/changes/NNNN-<slug>/`) = one pull request. Canonical behaviour lives in
[`openspec/specs/`](openspec/specs/); this file says what is done, what is running and what is next.

**Rules**

- Reserve the change number here (row with status Planned or In flight) *before* running
  `openspec new change NNNN-<slug>`, so parallel branches never collide.
- The final task of every change updates its row: status, and evidence (archive date + commit).
- Ideas from outside arrive as change-proposal issues (see [CONTRIBUTING.md](CONTRIBUTING.md));
  the maintainer triages them into a Planned row that links the issue.

**Status legend:** `Shipped` merged and archived · `In flight` branch/PR open · `Planned` accepted,
not started · `Blocked` waiting on an open question · `Deferred` accepted, not now.

## Phase 0 - Foundation

| Slice | Status | Capability | Evidence | Why now |
|---|---|---|---|---|
| 0.1.0 initial release | Shipped | all | commit `ae40e46` | Debian-family scanner, CBOM, German report |
| 0000-establish-baseline | Shipped | all 9 specs | `openspec/changes/archive/2026-12-03-0000-establish-baseline/` | Specs captured from 0.1.0 so every later change is a delta |

## Phase 1 - Reach and trust

| Slice | Status | Capability | Evidence | Why now |
|---|---|---|---|---|
| 0001-multi-distro-support | Shipped | host-platform-support, crypto-library-discovery, key-material-inventory, runtime-crypto-probing, secret-detection, inventory-output | `openspec/changes/archive/2026-12-03-0001-multi-distro-support/`, PR #4, CI 14/14 green | RHEL/Fedora, SUSE, Arch, Alpine: package DB backends, installer per package manager, container E2E tests per distribution (`tests/unit`, `tests/distro`) |
| 0002-lattice-confidence-classification | Shipped | quantum-risk-classification, inventory-output | PR #3, `openspec/changes/archive/2026-12-03-0002-lattice-confidence-classification/`, `docs/pqc-vertrauenslage.md` | Nov/Dec 2026 lattice results + NSA advisory: tag math family, flag reduced margin for low lattice levels, recommend highest level, cross-family hybrids and hash-based signatures for long-lived keys |
| 0003-contribution-standard | Shipped | (process, no spec delta) | PR #2, `openspec/changes/archive/2026-12-03-0003-contribution-standard/` | CONTRIBUTING.md, AGENTS.md and change-proposal issue template so agents can propose changes via `openspec explore` |
| 0004-ci-pipeline | Shipped | (process) | PR #5, `openspec/changes/archive/2026-12-03-0004-ci-pipeline/`, CI 20/20 green (lint, unit 3.8-3.14, 10+2 distro, ci-ok) | GitHub Actions: pytest + distro matrix + CBOM schema validation on every PR |
| 0017-user-path-fixes | Shipped | inventory-output, host-platform-support, secret-detection | `openspec/changes/archive/2026-12-04-0017-user-path-fixes/`, PR #20, unit tests (`tests/unit/test_user_path.py`), fresh Ubuntu 24.04 container: README path from a clone, second scan = first scan's findings, no own code or earlier output reported | Manual E2E of the documented user path (fresh container, README + install.sh, diff/merge/ssh/--image/--lang): second scan reported the first scan's output as P2 secrets, missing tools were silent, gitleaks reported the tool's own code and test files as P2, duplicate examples, misleading installer message, README gaps |
| 0018-scan-noise-reduction | Shipped | secret-detection, key-material-inventory, quantum-risk-classification, service-crypto-configuration, crypto-library-discovery, inventory-output | `openspec/changes/archive/2026-12-22-0018-scan-noise-reduction/`, unit tests (`tests/unit/test_scan_noise.py`), review gates 17 findings fixed, rules replayed on the scan that caused it: P1 66 -> 0, P2 2096 -> 94 | First scan of a real workstation: 66 P1 and 2096 P2, almost all noise (secrets per line, Go module cache, an application's CA bundle, guesses in SBOM files), an nginx comment read as cipher list, syft failure without a reason |
| 0019-bounded-syft-run | Shipped | crypto-library-discovery, inventory-output | `openspec/changes/archive/2026-12-22-0019-bounded-syft-run/`, PR #26, unit tests (`tests/unit/test_scan_noise.py`), real syft 1.58.0 on a live host (227,000 files, cold disk): 38 s instead of more than 200 s | First scan with a working syft call ran for 40 minutes without output: `go list` per go.mod, file hashing, no progress; `diff` output was scanned as host material |

## Phase 2 - Output and comparison

| Slice | Status | Capability | Evidence | Why now |
|---|---|---|---|---|
| 0005-report-i18n | Shipped | inventory-output | `openspec/changes/archive/2026-12-03-0005-report-i18n/`, PR #7 | English report next to German; language switch `--lang` |
| 0006-cbom-diff | Shipped | inventory-output | `openspec/changes/archive/2026-12-03-0006-cbom-diff/`, PR #8, review gates (security, spec/E2E, correctness: 8 findings fixed); also fixes CBOM depending on PYTHONHASHSEED | `pqc-inventory diff ALT NEU`: migrated/improved/regressed/new/removed, exit 1 on regression (CI gate), Markdown de/en + JSON |
| 0007-sarif-html-output | Shipped | inventory-output | `openspec/changes/archive/2026-12-03-0007-sarif-html-output/`, PR #10, review gates (correctness, security, spec, browser: 12 findings fixed, incl. 2 pre-existing: non-UTF-8 file names aborted the scan, line breaks in host values split report rows) | SARIF for code-scanning dashboards, single-file HTML report |
| 0014-output-i18n-followups | Shipped | inventory-output | `openspec/changes/archive/2026-12-03-0014-output-i18n-followups/`, PR #17, unit tests (`tests/unit/test_i18n_followups.py`), real scan CBOM schema-valid with no German left in `_en` values | From 0005 out of scope: English CBOM text layer (`pqc:*_en` siblings: recommendation, priority, priority reason, flags, status, advisory, purpose, role, protection, composed names) for every `--lang`; `--lang auto` (gettext order, else en) for scan, diff, merge; merge identity ignores `_en` |
| 0015-sarif-cwe-taxonomy | Shipped | inventory-output | `openspec/changes/archive/2026-12-03-0015-sarif-cwe-taxonomy/`, PR #16, real scan SARIF schema-valid with CWE-312/321/326/327/732/757 | From 0007 out of scope: CWE taxonomy (`run.taxonomies`) for SARIF rules, rule ids unchanged |

## Phase 3 - Coverage

| Slice | Status | Capability | Evidence | Why now |
|---|---|---|---|---|
| 0008-container-image-scan | Shipped | host-platform-support, service-crypto-configuration, inventory-output | `openspec/changes/archive/2026-12-03-0008-container-image-scan/`, PR #9, review gates 17 findings fixed, distro matrix scans every exported container with `--root` | `--root DIR`: offline scan of an unpacked image / rootfs, confined to the tree (RootFS: symlinks resolved inside the root, regular files only, nothing from the image executed) |
| 0009-more-services | Shipped | service-crypto-configuration, quantum-risk-classification | `openspec/changes/archive/2026-12-03-0009-more-services/`, PR #6, CI green (unit + 13 distro jobs with service fixtures) | PostgreSQL, MySQL/MariaDB, DNSSEC (BIND, Knot, Unbound, resolved), Kubernetes (TLS, Go PQ default, etcd secret encryption), Kerberos KDC/keytabs, Postfix effective config. Dovecot/Exim/LDAP/Redis left for a follow-up |
| 0010-fleet-scan | Shipped | inventory-output | `openspec/changes/archive/2026-12-03-0010-fleet-scan/`, PR #15, review gates (correctness, security, spec/E2E: 17 findings fixed, incl. an output directory that could overwrite a host scan and false algorithm conflicts on real fleets; also fixes a `diff` crash on out-of-range timestamps); distro matrix merges scans in every container and host + image scan on the runner, merged CBOMs validated | `pqc-inventory merge SCAN...`: offline merge of finished scans into one CBOM + report.md + summary.json (per-host provenance, dedupe by bom-ref + content, fleet priorities by host count, caveats), exit 1 on P1 in the fleet; no remote execution (0016) |
| 0016-fleet-ssh-runner | Shipped | host-platform-support | `openspec/changes/archive/2026-12-03-0016-fleet-ssh-runner/`, PR #18, CI 21/21 green (every distro container runs sshd on loopback: root + unprivileged scan over SSH, resume, unreachable host, option injection; collected and merged CBOMs validated) | `pqc-inventory ssh HOST...`: read-only scan on many hosts over the operator's OpenSSH (BatchMode, no credentials handled), tool shipped as in-memory zipapp, nothing left on the target, untrusted tar stream extracted safely into `DIR/<host>/` (merge layout), `--merge`, resume, exit 0/1/2/3 |
| 0011-more-services-2 | Shipped | service-crypto-configuration, quantum-risk-classification | `openspec/changes/archive/2026-12-03-0011-more-services-2/`, PR #12, CI 21/21 green (lint, unit 3.8-3.14, distro matrix with service fixtures and secret-leak check), review gate 12 findings fixed | Follow-up of 0009: Dovecot, Exim, OpenLDAP (slapd, ldap.conf), Redis/Valkey, MongoDB effective TLS/auth configuration; `{SCHEME}` password storage classification |
| 0012-starttls-probing | Shipped | runtime-crypto-probing, quantum-risk-classification | `openspec/changes/archive/2026-12-03-0012-starttls-probing/`, PR #14, review gates (correctness, security, spec: 32 findings, real ones fixed incl. 2 pre-existing: probes could contact a foreign address bound with IP_FREEBIND, `ECDH, prime256v1` parsed as generic ECDH), real scan vs. Postfix, Dovecot, slapd, PostgreSQL 16, MariaDB 10.11, distro E2E with fake STARTTLS/plaintext mail services | Loopback STARTTLS for SMTP, IMAP, POP3, LDAP, PostgreSQL, MySQL/MariaDB (openssl `-starttls`, Python `ssl` fallback); services without STARTTLS P1 reachable / P4 local; plaintext login before TLS flagged |
| 0013-oci-image-input | Shipped | host-platform-support, inventory-output | `openspec/changes/archive/2026-12-03-0013-oci-image-input/`, PR #13, review gates 16 findings fixed, distro matrix commits + `docker save`s every container and scans the archive with `--image` | `--image PATH`: OCI layout or `docker/podman save` archive scanned directly (digests verified, layers + whiteouts unpacked safely into a private temp dir, then the `--root` path); exit 3 for unscannable images |
