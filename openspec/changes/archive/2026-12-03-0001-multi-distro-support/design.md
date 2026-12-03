## Context

0.1.0 read `/var/lib/dpkg/info/*.list` directly and called `dpkg-query`; the installer refused
anything without apt. A neighbouring session started the port (pkgdb backends, POSIX installer,
fallbacks, unit tests); this change finishes it and adds the proof: container tests per family.

## Decisions

### Package database over os-release
The family from os-release (`ID`, `ID_LIKE`) is reported, but ownership uses the database
that exists on disk (`/var/lib/dpkg/info`, `/var/lib/pacman/local`, `/lib/apk/db/installed`,
`/var/lib/rpm` or `/usr/lib/sysimage/rpm`). Derivatives with odd os-release files still work.

### Read databases as files where possible
dpkg, pacman and apk are parsed directly (fast, no tool needed). rpm uses one
`rpm -qa --qf '[%{FILENAMES}\t%{NAME}\n]'` call (the Berkeley/SQLite/ndb formats are not
parseable with the stdlib); the call is logged in commands.log. Fallback when `rpm` is
missing: no ownership, scan continues, note in the report.

### usrmerge
Lookups try the path, its realpath, and `/usr`-prefixed / unprefixed variants, because
Debian, Fedora and Arch register files under different prefixes than ldconfig reports.

### purl
`pkg:deb/<os-id>/<name>@<ver>?arch=`, `pkg:rpm/<os-id>/<name>@<ver-rel>?arch=&distro=`,
`pkg:alpm/<os-id>/...`, `pkg:apk/<os-id>/...?distro=` following the purl type definitions.

### Fallbacks (new external-tool dependencies and what happens without them)
- `ldconfig -p` missing or empty (musl): glob the standard library directories.
- `ss` missing (minimal containers): parse `/proc/net/tcp` and `/proc/net/tcp6` LISTEN rows.
- `rpm` missing on an rpm system: no package attribution, note.
- `setpriv` (tests only) missing: the unprivileged test run is skipped with a message.

### Distribution tests
`tests/distro/run.sh` starts one container per row of `distros.tsv`, mounts the repo
read-only, and runs `in-container.sh` (POSIX sh, Alpine has no bash): `install.sh
--no-external`, throwaway fixtures (world-readable RSA key, EC certificate, Ed25519 SSH key,
`.env` secrets), a root scan that must exit 2 (P1), an unprivileged scan via `setpriv`, then
`check_scan.py` (stdlib, runs with the installed Python). The host validates the CBOM with
`cyclonedx-python-lib`'s strict validator. `JOBS` sets local parallelism; in CI every
distribution is its own job. `E2E_DOCKER_ARGS` / `E2E_PRE` adapt to proxies or mirrors
without touching the repo.

## Risks

- Image tags move (`latest`, rolling): a red job can be upstream breakage. Mitigation: failing
  logs and scan output are uploaded as artifacts per distribution.
- Docker Hub rate limits on CI: acceptable for now; mirror images later if it bites.
