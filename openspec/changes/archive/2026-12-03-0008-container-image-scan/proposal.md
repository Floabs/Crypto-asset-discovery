## Why

Most production cryptography now ships inside container images and VM/appliance root filesystems that are
built in CI and never run on the auditor's machine. Today the scanner only describes the host it runs on, so an
image has to be started (and trusted) before it can be inventoried. A PQC migration plan needs the inventory
*before* deployment: which libraries, keys, certificates and TLS/SSH settings an image carries, attributed to
the image's own packages. Change 0009 already gave the service scanners a `root` argument for fixture trees and
its security review flagged the open risk: following absolute symlinks inside an untrusted tree would read the
scanning host's files (`/etc/shadow`, host keys) and report them as part of the image.

## What Changes

- New CLI option `--root DIR`: scan an unpacked image or root filesystem (e.g. `docker export`, `podman
  mount`, `skopeo copy` + `umoci unpack`, a mounted VM disk) offline. Report paths are paths *inside* the
  image (`/etc/ssh/sshd_config`), not host paths.
- New module `pqcinv/rootfs.py` (`RootFS`): one choke point for every file-system access of every scanner.
  In image mode it resolves paths like `openat2(RESOLVE_IN_ROOT)`: absolute symlink targets are re-rooted,
  `..` is clamped at the root, symlink loops stop after 40 hops, and only regular files are ever opened
  (no FIFOs, sockets or device nodes, which inside an image would refer to the host's devices). On the live
  host (`/`, the default) it is a thin pass-through, so host scans behave exactly as before.
- `Context` carries the `RootFS`; `core`, `pkgdb` and all scanners (`software`, `keys`, `configs`,
  `services`, `secrets`, `runtime`) read through it.
- Image mode never executes anything from the image and never asks the host about itself:
  - `runtime` (processes, listening ports, handshakes) is skipped with a note; probing is implied off.
  - Host-describing tool queries (`ldconfig -p`, `openssl list`, `ssh -Q`, `gnutls-cli --list`,
    `gpg --version`, `sshd -T`, `ssh -G`, `nginx -T`, `doveconf`, `postconf`, `systemctl`, `lsblk`,
    `/proc/crypto`, `mokutil`, `uname`) are replaced by the image's files: library directories, `sshd_config`,
    `ssh_config`, nginx/Apache/Dovecot/HAProxy files, `main.cf`, `/boot/config-*`.
  - Host tools that only *parse a file* (`readelf`, `openssl x509/pkey/pkcs12`, `ssh-keygen -l`, `keytool`,
    `gpg --show-keys`, `klist -k -e`, `syft`, `gitleaks`) are still used on the confined path.
- Package attribution, OS id/family, architecture, hostname and file owner names come from the image
  (`/etc/os-release`, its package database, ELF header of `/bin/sh`, `/etc/hostname`, `/etc/passwd`,
  `/etc/group`). rpm databases are read with `rpm --dbpath <confined path>` instead of `--root`.
- CBOM metadata records the scan target (`pqcinv:scan-target` = `host` | `rootfs`); the report states that an
  image was scanned offline and which modules could not apply.

## Capabilities

### Modified Capabilities
- `host-platform-support`: offline scan of a root filesystem, confinement to that root, image-derived
  platform metadata.
- `service-crypto-configuration`: configuration taken from files when the effective configuration cannot be
  queried from a running daemon.
- `inventory-output`: scan target in the CBOM metadata and the report.

## Impact

- Code: `pqcinv/rootfs.py` (new), `pqcinv/core.py`, `pqcinv/cli.py`, `pqcinv/pkgdb.py`, `pqcinv/output.py`
  (metadata and one report line), all of `pqcinv/scanners/`. Tests: `tests/unit/test_rootfs.py` (new),
  `tests/unit/test_image_scan.py` (new), image-scan step in `tests/distro/`.
- Distributions: all. The image can be of any supported family regardless of the host's family (e.g. an
  Alpine image scanned on Debian); rpm images need the `rpm` tool on the host for package attribution, else a
  note is recorded.
- Invariants:
  (1) read-only: the image tree is only read; nothing is written under `--root`, output goes to `-o`.
  (2) no secret material: unchanged rules; additionally confinement guarantees that host secrets reachable
  through image symlinks are never read (regression tests with absolute, relative and directory symlinks,
  loops, FIFOs).
  (3) deterministic/offline: image mode opens no network connection at all.
  (4) no new dependency; `rpm` stays optional.
  (5) CBOM stays CycloneDX 1.6 valid (only new metadata properties).
  (6) distribution-neutral: works for every family and across families.

## Out of scope

- Pulling or unpacking images (registry access, OCI layer handling, whiteouts): the user unpacks with
  `docker export`, `podman mount`, `umoci`, `skopeo`; the README shows how. Scanning an OCI layout or a tarball
  directly may follow as its own slice.
- Effective defaults of daemons that are only knowable by running them (OpenSSH, Postfix, nginx built-ins):
  reported as "explicit values only" with a note.
- Defending against a tree that is modified *while* it is scanned (TOCTOU on intermediate directories); the
  final component is opened with `O_NOFOLLOW` and checked with `fstat`.
