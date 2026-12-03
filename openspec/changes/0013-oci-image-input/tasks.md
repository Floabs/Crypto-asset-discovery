# Tasks

## 1. Unpacking

- [ ] 1.1 `pqcinv/ociimage.py`: input detection (OCI layout dir/tar, Docker archive dir/tar), confined blob access, size-capped JSON, digest checks (blobs + diff_ids) - unit tests `tests/unit/test_ociimage.py`
- [ ] 1.2 Image selection: nested indexes, `--image-ref` (tags, ref.name, containerd name, digest prefix), `--platform`; non-unique selection lists candidates - unit tests
- [ ] 1.3 Layer applier: normalised names, in-root parent resolution, replace-without-follow, regular/dir/symlink/hardlink, no devices/FIFOs, no set-id on disk, whiteouts + opaque (order-independent), size/entry caps - unit tests (traversal, symlinked parent, hardlink escapes, devices, bombs, whiteout orders)
- [ ] 1.4 Decompression by magic bytes: gzip, bzip2, xz, zstd (`compression.zstd` or `zstd` tool), encrypted layers refused - unit tests

## 2. Integration

- [ ] 2.1 `RootFS(meta=...)`: lstat/stat overlay mode/uid/gid from the image - unit tests
- [ ] 2.2 `cli.py`: `--image`, `--image-ref`, `--platform`, `--image-max-gb`, mutual exclusion with `--root`, staging lifecycle (finally, Ctrl-C), exit 2 on image errors, labels without temp path, `--root` hint for image layouts
- [ ] 2.3 `output.py`: `pqcinv:scan-target=image`, image ref/digest/platform properties, report line; i18n entries
- [ ] 2.4 E2E unit test: docker-archive and OCI layout of the same fixture image give the same findings; CBOM schema-valid; no temp path in output; no temp dir left; non-root owners/modes

## 3. Distro and docs

- [ ] 3.1 Distro test: `docker save` each distribution container (committed) and scan it with `--image`
- [ ] 3.2 README: `--image` usage (docker save, podman save, skopeo), `$TMPDIR`, limits
- [ ] 3.3 Independent review gates (correctness, security, spec compliance) + real image scan
- [ ] 3.4 Update the ROADMAP.md row of 0013 (status + evidence)
