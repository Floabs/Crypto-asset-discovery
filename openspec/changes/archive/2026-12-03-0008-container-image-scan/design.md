## Context

Scanners address files by absolute paths (`/etc/ssh/sshd_config`, walks below `/usr/lib`) and call `open`,
`glob`, `os.walk` and `os.path.*` directly. 0009 added `root=` to the service scanners by joining
`root + path`, which is fine for trusted fixture trees but follows absolute symlinks out of the tree.
Container images are untrusted input: whoever built the image controls every symlink and special file in it.

## Goals / Non-Goals

- Goals: one `--root` switch that runs every applicable module against an unpacked tree; report paths as seen
  inside the image; impossible to read host files through the tree; no change to host scans.
- Non-goals: image pulling/unpacking, daemon default emulation, concurrent-modification defence.

## Decisions

### D1 Guest paths everywhere, one file-system facade (`RootFS`)
Scanners keep working with absolute *guest* paths (`/etc/...`), which are also what the report shows. Every
file-system access goes through `ctx.fs` (`open`, `read_text`, `exists`, `isfile`, `isdir`, `listdir`,
`glob`, `walk`, `lstat`, `realpath`, `readable`, `host`). In host mode each method is the plain `os` call, so
host scans are byte-for-byte the same code path as before (regression risk limited to the indirection).
Alternative rejected: converting host paths back to guest paths after the fact. It needs the same resolution
at every open anyway and makes every scanner aware of two path spaces.

### D2 Resolution like `openat2(RESOLVE_IN_ROOT)`
`RootFS.resolve(guest)` walks the path component by component with `lstat`: `..` never leaves the root,
a symlink's target is spliced into the remaining components (absolute targets restart at the root), more
than 40 symlinks → unresolvable (`ELOOP`), a missing component keeps the rest lexical (result does not
exist). Python's stdlib has no `openat2`, and `os.path.realpath` resolves against the host. The final open
uses `O_NOFOLLOW | O_NONBLOCK | O_NOCTTY`; `lstat` before and `fstat` after must both say regular file, so a
FIFO, socket or device node (`/dev/sda` inside an image is the host's disk) is never opened.
This closes the open item from the 0009 security review.

### D3 Walks stay inside the tree
`RootFS.walk` resolves the start directory, then uses `os.walk(followlinks=False)`; entries are reported
under the requested guest prefix (as `os.walk('/lib')` does on a host). `iter_files` already drops symlinks
and non-regular files. The output directory and the private temp directory are pruned from walks in both
modes, so a scan never inventories its own output.

### D4 Never execute the image, never describe the host as the image
Commands only come from the host's `PATH`; nothing under the root is executed (a test plants executables
named `sshd`, `openssl`, `ldconfig`, `postconf` in the image that would leave a marker if run). Tools that
describe the running host (`ldconfig -p`, `openssl list`, `ssh -Q`, `sshd -T`, `ssh -G`, `nginx -T`,
`postconf`, `doveconf`, `systemctl`, `lsblk`, `cryptsetup`, `mokutil`, `/proc/*`, `uname`) are not used in
image mode. File parsers on the host (`readelf`, `openssl x509|pkey|pkcs12|req`, `ssh-keygen -l`, `keytool`,
`gpg --show-keys`, `klist -k -e`, `syft`, `gitleaks`) receive the *confined host path* of a regular file.
`openssl ciphers` macro expansion is host-OpenSSL-specific, so in image mode cipher strings are reported as
written (same rule 0009 introduced with `live=False`).

### D5 What replaces the host queries
| Module | Host mode | Image mode |
|---|---|---|
| libs | `ldconfig -p`, tool algorithm lists, readelf | crypto sonames in the image's library dirs (incl. multiarch dirs), readelf symbols |
| sbom | `syft dir:/` | `syft dir:<root>` with root-relative excludes |
| configs/ssh | `sshd -T`, `ssh -G` | `sshd_config` (+ `Include`), `ssh_config` explicit values; note on defaults |
| configs/tls | `openssl version -d`, `nginx -T`, `doveconf -n` | `openssl.cnf` at the family paths, nginx/Apache/Dovecot/HAProxy files |
| configs/disk, kernel | `lsblk`, `/proc/crypto`, `/boot/config-$(uname -r)` | disk skipped, `/boot/config-*` of the image |
| configs/auth | `/etc/shadow` etc. | same files inside the image |
| services | `live=True` | `root=<root>, live=False` (0009 hook) with confined reads |
| runtime | processes, ports, handshakes | skipped with a note |
| keys, secrets | walks | same walks, confined |
Platform metadata: os-release, package DB, `/etc/hostname`, architecture from the ELF header of `/bin/sh`
(fallback `/etc/apk/arch`), file owner/group names from the image's `/etc/passwd` / `/etc/group` (numeric id
when unknown). Kernel is reported as `-` (an image has no running kernel).

### D6 Package databases
dpkg, pacman and apk databases are plain files and are read through `RootFS`. For rpm the host `rpm` binary is
called with `--dbpath <confined db dir>` (not `--root`, which would follow the image's symlinks on the host).
If `rpm` is missing on the host, attribution is skipped with a note. A confined path that is itself unusable
(dangling, outside) simply yields no database.

### D7 CLI semantics
`--root DIR` must be an existing directory; `--root /` is the normal host scan. Image mode implies
`--no-probe` and skips `runtime` with a note even if requested explicitly. `--full`, `--key-paths`,
`--secret-paths`, `--bin-paths` are interpreted as guest paths. The default output name uses the image
directory's basename instead of the host name; an output directory inside the root is allowed but pruned
from the scan.

### D8 Output
CBOM metadata gains `pqcinv:scan-target` (`host` or `rootfs`); no host path of the root is written into the
CBOM (keeps output independent of where the image was unpacked, helps 0006 diffing). The report adds one line
naming the scan target. New user-facing strings follow the i18n rules of 0005 when that change is on `main`.

## Risks / Trade-offs

- Explicit-values-only SSH/Postfix/nginx results can under-report defaults of an image; mitigated by a note
  per affected service, and by `pkgdb` versions in the report so a reader can apply version defaults.
- Walking with per-component `lstat` costs more syscalls than `open()`; measured on a Debian rootfs it stays
  well below the binary scan's cost (see tasks 4.x).
- TOCTOU on intermediate directories of a tree that changes during the scan is out of scope (unpacked images
  are static and owned by the auditor).
- Host tools that parse a file (ssh-keygen, openssl, keytool, gpg, klist, readelf) get a private copy in an
  empty temp directory, never the path inside the image: ssh-keygen also opens `<file>.pub`, sqlite (rpm) writes
  `-shm`/`-wal` next to the database. The rpm database is copied the same way (security gate finding).
- Include chains (sshd_config, postgresql.conf, unbound) read each file once and at most 200 files; `read_text`
  refuses files above 64 MB (sparse files in an image).
- syft runs with `--base-path <root>`; gitleaks does not follow symlinks. Whether gitleaks opens FIFOs is not
  verified; its 30-minute timeout bounds the worst case.
- ELF machine -> architecture covers the common 64-bit platforms; mips/armel variants map coarsely (purl `arch=`
  only).
- Root-owned files unpacked by a non-root user can be unreadable; the existing "not root" note is adapted to
  say so in image mode.
