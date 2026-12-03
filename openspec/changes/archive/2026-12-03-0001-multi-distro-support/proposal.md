## Why

pqc-inventory 0.1.0 only runs on Debian-family hosts: the installer requires apt, package
ownership comes from dpkg, and purls are hard-coded as `pkg:deb`. Servers that need a
post-quantum inventory most often run RHEL/Fedora, SUSE or Alpine (containers), so the
tool must work there with the same result quality, and that claim must be proven by tests
on every family instead of a manual run on one VM.

## What Changes

- Distribution detection from os-release (`ID`, `ID_LIKE`) into one of the families Debian,
  RHEL/Fedora, SUSE, Arch, Alpine; the package database actually present (dpkg, rpm, pacman,
  apk) decides package ownership.
- Package ownership and versions for dpkg, rpm, pacman and apk; purl type per database
  (`deb`, `rpm`, `alpm`, `apk`).
- `install.sh` becomes POSIX sh and supports apt, dnf/yum, zypper, pacman and apk with
  per-family package names; picks a Python >= 3.8 (installs one on SUSE Leap if needed).
- Fallbacks for minimal systems: library discovery without `ldconfig -p` (musl), listening
  sockets from `/proc/net/tcp{,6}` without `ss`.
- Repository-signing keyrings of every family (RPM GPG keys, pacman and apk keys) are trust
  anchors like APT keyrings.
- CBOM metadata records OS id, family and package database.
- Bug fixes found by the new tests: PEM certificates were never parsed (bytes passed to a
  text-mode subprocess), explicit scan roots below /tmp were skipped, `DB_PASSWORD=`-style
  assignments were not detected, rpm ownership was empty on current rpm versions (scalar tag
  inside a file iterator), and with gitleaks installed the built-in rules were skipped although
  gitleaks misses generic config passwords (built-in rules now always run, deduplicated per line).
- `tests/distro/`: one fresh container per distribution (10 images), install + root and
  unprivileged scan with fixtures, 22 assertions, strict CycloneDX 1.6 validation; runs in
  parallel locally (`tests/distro/run.sh`) and as a GitHub Actions matrix, one job per
  distribution, plus a job exercising the checksum-verified syft/gitleaks download.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `host-platform-support`: supported families, distribution detection, installer per package
  manager, package ownership across package databases.
- `crypto-library-discovery`: library discovery without the dynamic-linker cache; attribution
  for every package database.
- `key-material-inventory`: repository-signing keyrings of all families are trust anchors.
- `runtime-crypto-probing`: listening sockets discovered without `ss`.
- `secret-detection`: built-in rules always run, gitleaks adds to them.
- `inventory-output`: purl type follows the package database; host platform metadata in the CBOM.

## Affected families

All: Debian (regression-tested), RHEL/Fedora, SUSE, Arch, Alpine (new).

## Invariants

- **Read-only (1):** package databases are only read (files or `rpm -qa`); no package manager
  is invoked during a scan. `install.sh` stays a separate explicit step.
- **Zero hard runtime dependencies (4):** new code is stdlib only; every new fallback keeps a
  scan running when `ldconfig`, `ss` or a package database is missing, and records a note.
- **Valid output (5):** every distribution test validates the CBOM strictly against CycloneDX 1.6.
- **Distribution-neutral (6):** this change is the implementation of that invariant.

## Out of scope

- Scanning an unpacked image or foreign root (`--root`, ROADMAP 0008).
- Non-glibc/musl userlands beyond Alpine (e.g. NixOS, Guix), BSDs, macOS.
- Flatpak/Snap package ownership (files are still scanned, just not attributed).
- Lint, coverage and release automation (ROADMAP 0004-ci-pipeline builds on the workflow added here).

## Impact

- Code: new `pqcinv/pkgdb.py`; `core.py`, `cli.py`, `output.py`, `scanners/{software,keys,runtime,secrets}.py`.
- Installer: `install.sh` rewritten (same options, POSIX sh).
- Tests: `tests/unit` (new), `tests/distro` (new), `.github/workflows/distro-e2e.yml` (new).
