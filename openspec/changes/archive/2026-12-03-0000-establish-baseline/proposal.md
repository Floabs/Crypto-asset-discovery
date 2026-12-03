# Proposal

## Why

pqc-inventory 0.1.0 exists as working code but its behaviour is only described in the README.
Contributors (human or agent) need a canonical, testable contract to propose changes against,
and the roadmap needs specs to cite. This change records the shipped 0.1.0 behaviour as the
baseline; every later change is a delta against it.

## What Changes

- Record the existing behaviour of all scanners, the classification model and the outputs as
  nine capability specs. No code changes.
- Record the project invariants in `openspec/project.md` and project rules in `openspec/config.yaml`.

## Capabilities

### New Capabilities

- `crypto-library-discovery`: installed crypto libraries, versions, packages, supported algorithms.
- `binary-crypto-detection`: ELF linkage and embedded/own crypto implementations.
- `key-material-inventory`: certificates, keys, keystores, keyrings, attribution to programs.
- `service-crypto-configuration`: effective crypto settings of SSH, TLS services, VPN, LUKS, auth.
- `runtime-crypto-probing`: loopback handshakes and processes with loaded crypto libraries.
- `secret-detection`: redacted plain-text credential findings.
- `quantum-risk-classification`: algorithm status, NIST level, CNSA 2.0, migration priority.
- `inventory-output`: CBOM, report, CSV, summary, command log, exit codes.
- `host-platform-support`: installer, privileges, package ownership (Debian family at baseline).

### Modified Capabilities

None (first change).

## Invariants

Documents invariants 1-6 of `openspec/project.md`; changes none of them.

## Distribution families

Debian family only at baseline (dpkg, apt). Other families follow in change 0001.

## Out of scope

Any behaviour change, including bug fixes noticed while writing the specs (those become roadmap rows).

## Impact

Documentation only: `openspec/`.
