# Tasks

## 1. Confinement layer

- [ ] 1.1 `pqcinv/rootfs.py`: `RootFS` with RESOLVE_IN_ROOT-style `resolve`, regular-file-only `open`, `walk`, `glob`, `listdir`, `realpath`, owner names from the image; host mode pass-through - unit tests `tests/unit/test_rootfs.py` (absolute/relative/dir symlinks, `..`, loops, FIFO, dangling, host identity)
- [ ] 1.2 `Context(root=...)` carries `fs`, `live`; output/temp dirs pruned from walks; `file_meta` via `fs`

## 2. Platform and packages

- [ ] 2.1 `pkgdb`: all backends read through `RootFS`; rpm via `--dbpath`; `owner()` uses confined realpath - unit tests
- [ ] 2.2 `system_info` from the image (os-release, hostname, ELF arch, apk arch); no host kernel/hostname in image mode

## 3. Scanners

- [ ] 3.1 `software`: library dirs instead of `ldconfig`, no host algorithm lists, confined readelf/ELF walk, syft `dir:<root>`
- [ ] 3.2 `keys`: confined walks and file-parsing tools, attribution realpath
- [ ] 3.3 `configs`: sshd/ssh config files, openssl.cnf/nginx/Apache/Dovecot/HAProxy/VPN/auth/kernel via `fs`; host-only queries skipped
- [ ] 3.4 `services`: `_read`/`_glob`/`_exists`/`_real` confined; scan_services gets root + live from the context
- [ ] 3.5 `secrets`: confined builtin walk, gitleaks on the confined dir with guest paths in findings
- [ ] 3.6 `runtime`: skipped in image mode with a note

## 4. CLI, output, end-to-end

- [ ] 4.1 `--root`, implied `--no-probe`, default output name, adapted non-root note
- [ ] 4.2 CBOM metadata `pqcinv:scan-target`, report line; no host root path in CBOM
- [ ] 4.3 E2E unit test: fixture image with planted binaries, escaping symlinks, FIFO, legit in-image symlinks, dpkg DB, passwd; CBOM schema-valid, no marker, no host data
- [ ] 4.4 Distro test: export a real container image per family and scan it with `--root` from the runner
- [ ] 4.5 Independent review gates (correctness, security, spec compliance) + real image scan

## 5. Docs and roadmap

- [ ] 5.1 README: `--root` usage with `docker export` / `podman mount`
- [ ] 5.2 Update the ROADMAP.md row of 0008 (status + evidence)
