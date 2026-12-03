# Project Overview

## What we are building

**pqc-inventory** creates a structured cryptographic inventory of a running Linux host and
classifies every finding by its quantum risk. It answers the first question of every
post-quantum migration (NSA CNSA 2.0, EU PQC roadmap, BSI TR-02102): *where does this machine
use which cryptography, who uses it, and what must be migrated first?*

Output is a CycloneDX 1.6 CBOM for machines plus a human-readable report with migration
priorities. The tool targets administrators and auditors who need a reproducible,
explainable result they are allowed to run on production systems.

## Non-negotiable invariants (every change is reviewed against these)

1. **Read-only.** A scan never modifies the scanned system. Writes go only to the chosen output
   directory and a private temporary directory that is removed at the end. No package installs,
   no config changes, no service restarts during a scan (`install.sh` is a separate, explicit step).
2. **No secret material in output.** Private keys, passwords, tokens and key bytes are never
   written anywhere. Only metadata (type, size, public fingerprint, path, owner, mode, user)
   and redacted hints.
3. **Deterministic and offline.** No AI or remote service at runtime. The only network traffic is
   the optional handshake against services listening on the scanned host itself (`--no-probe`
   disables it). The same host state yields the same classification. The `ssh` subcommand (0016) is
   an explicit orchestration step, like `install.sh`: it runs this unchanged scan on hosts the operator
   names, with the operator's own SSH client, and never contacts anything else.
4. **Zero hard runtime dependencies.** Python 3.8+ standard library. Every external tool is
   optional; a missing tool lowers coverage, is recorded as a note, and never aborts the scan.
5. **Valid, explainable output.** The CBOM validates against the official CycloneDX 1.6 schema.
   Every executed command is recorded in `commands.log`; every classification names its reason.
6. **Distribution-neutral.** Behaviour is specified per capability, not per distribution. Package
   managers, paths and tool names differ; the capability must hold on every supported family.

## Supported platforms

| Family | Examples | Package database | Status |
|---|---|---|---|
| Debian | Debian, Ubuntu, Kali, Parrot, Mint | dpkg | supported (0.1.0), CI-tested |
| RHEL/Fedora | Fedora, RHEL, Rocky, AlmaLinux, CentOS Stream, Amazon Linux | rpm | supported (0001), CI-tested |
| SUSE | openSUSE Leap/Tumbleweed, SLES | rpm | supported (0001), CI-tested |
| Arch | Arch Linux, Manjaro, EndeavourOS | pacman | supported (0001), CI-tested |
| Alpine | Alpine Linux | apk | supported (0001), CI-tested |

## Capabilities

| Capability | One-liner |
|---|---|
| [`crypto-library-discovery`](specs/crypto-library-discovery/spec.md) | Installed crypto libraries, their versions, owning packages and supported algorithms |
| [`binary-crypto-detection`](specs/binary-crypto-detection/spec.md) | ELF linkage to crypto libraries and embedded/own crypto implementations |
| [`key-material-inventory`](specs/key-material-inventory/spec.md) | Certificates, keys, keystores, keyrings and their attribution to programs |
| [`service-crypto-configuration`](specs/service-crypto-configuration/spec.md) | Effective crypto settings of SSH, TLS services, VPNs, disk encryption, auth |
| [`runtime-crypto-probing`](specs/runtime-crypto-probing/spec.md) | Live loopback handshakes and processes using crypto libraries |
| [`secret-detection`](specs/secret-detection/spec.md) | Plain-text credentials, always redacted |
| [`quantum-risk-classification`](specs/quantum-risk-classification/spec.md) | Algorithm status, NIST level, CNSA 2.0 and migration priority |
| [`inventory-output`](specs/inventory-output/spec.md) | CBOM, report, CSV, summary, command log, exit codes |
| [`host-platform-support`](specs/host-platform-support/spec.md) | Installation, distribution detection, privileges, package ownership |

Images and root filesystems: `--root DIR` (0008) scans an unpacked image of any supported family offline,
independent of the scanning host's family; every file access goes through `pqcinv/rootfs.py` (`ctx.fs`).
`--image PATH` (0013) unpacks an OCI layout or `docker`/`podman save` archive safely into a private temp
directory (`pqcinv/ociimage.py`) and then takes the same path; image modes/owners come from a metadata map in `RootFS`.

## Conventions

- Code: Python 3.8+ stdlib, package `pqcinv/`, one module per scanner under `pqcinv/scanners/`. Scanners never call
  `open`/`os.path`/`glob` on scanned paths directly: they use `ctx.fs` (RootFS), so host and image mode share one code path.
- Tests: `tests/unit` (pytest, no root, no network), `tests/distro` (container per distribution
  family, full scan + schema validation). CI runs both on every pull request.
- Work flows through OpenSpec changes (`openspec/changes/NNNN-<slug>/`) and ROADMAP.md rows.
  Change numbers are reserved in ROADMAP.md before a change is created, so parallel work never collides.
  External contributions start as a change-proposal issue, see CONTRIBUTING.md.
