## Why

Change 0008 made offline image scans possible, but only for an image that is already unpacked to a directory:
the user has to create a container (`docker create` + `docker export`) or install `umoci`. In CI pipelines
and on auditor laptops the image usually exists as a file instead: the output of `docker save`,
`podman save`, `skopeo copy ... oci-archive:` or an OCI layout directory from a registry mirror. Unpacking such
an archive correctly is not `tar -x`: layers must be applied in order, whiteouts (`.wh.<name>`,
`.wh..wh..opq`) delete lower-layer files, and every layer is untrusted input that can carry `../` names,
symlinked parents, hardlinks to host paths, device nodes and decompression bombs. Doing this inside the tool,
safely and without a runtime dependency, removes the last manual step and the most error-prone one.

## What Changes

- New CLI option `--image PATH` (mutually exclusive with `--root`): PATH is an OCI image layout (directory or
  tar, also gzip-compressed) or a Docker/Podman archive (`docker save`, `podman save`, both legacy
  `manifest.json` format and the OCI layout written by Docker >= 25). Selection options: `--image-ref REF`
  when the archive holds several images, `--platform OS/ARCH[/VARIANT]` for a multi-platform index.
  `--image-max-gb N` (default 16) caps the unpacked size.
- New module `pqcinv/ociimage.py`: reads index, manifests and config, verifies every blob digest (and the
  uncompressed layer digest against the config's `diff_ids`), decompresses layers (gzip, bzip2, xz from the
  standard library; zstd via Python 3.14's `compression.zstd` or the optional `zstd` host tool) and applies
  them in order into a private `0700` temporary directory, with overlay whiteout semantics.
- Safe unpacking: entry names are normalised inside the image root; parent directories are resolved with the
  0008 in-root resolution (`RootFS.resolve`), so a symlinked parent from a lower layer cannot redirect writes
  out of the staging tree; existing entries are replaced without following them; hardlinks may only target
  files already in the staging tree; device nodes, FIFOs and sockets are never created; set-id bits are never
  set on disk; size and entry-count caps stop decompression and inode bombs.
- Image metadata stays faithful without privileges: on disk every file is owner-readable (`0600`/`0700`), the
  image's mode, uid and gid live in a metadata map that `RootFS.lstat/stat` report, so owner names, modes
  (world-readable keys = P1) and set-id bits come from the image even when the scan does not run as root.
- The scan itself is the 0008 image scan (`RootFS`, nothing executed, runtime skipped, no network).
- CBOM metadata: `pqcinv:scan-target=image` plus `pqcinv:image-ref`, `pqcinv:image-digest` (manifest digest)
  and `pqcinv:image-platform`; the report names the image instead of a directory. The temporary directory
  path never reaches any output file.
- `--root DIR` pointed at an OCI layout or a `docker save` directory stops with a hint to use `--image`.

## Capabilities

### Modified Capabilities
- `host-platform-support`: image archives and OCI layouts as scan input, safe layer unpacking, image
  selection.
- `inventory-output`: scan target `image` and image provenance in the CBOM metadata.

## Impact

- Code: `pqcinv/ociimage.py` (new), `pqcinv/rootfs.py` (metadata override), `pqcinv/core.py`
  (`Context(meta=..., image=...)`), `pqcinv/cli.py` (options, staging lifecycle, labels), `pqcinv/output.py`
  (metadata properties, report line), `pqcinv/i18n.py`. Tests: `tests/unit/test_ociimage.py` (new),
  image-archive step in `tests/distro/run.sh` (`docker save` of each distribution container).
- Distributions: all, on both sides: the image can be of any family and the scanning host any family.
- Invariants:
  (1) read-only: the input file or directory is only read; layers are unpacked into a private temporary
  directory that is removed at the end, also on errors and Ctrl-C; nothing is written outside it and `-o`.
  (2) no secret material: unchanged rules; the unpacked tree is deleted after the scan, and unpacking never
  creates a path outside the staging tree, so host files are never read or overwritten.
  (3) deterministic/offline: no registry access, no network; same archive, same result.
  (4) no new dependency: tarfile/gzip/bz2/lzma/hashlib/json from the standard library; zstd layers need
  Python >= 3.14 or the optional `zstd` tool, else the scan stops with a clear message.
  (5) CBOM stays CycloneDX 1.6 valid (new metadata properties only).
  (6) distribution-neutral.

## Out of scope

- Pulling from a registry (`docker://`, `registry://`): network access contradicts invariant 3; the README shows
  `skopeo copy` / `docker save` to obtain an archive.
- Encrypted layers (`+encrypted`), signature verification (cosign, notation) and foreign/non-distributable
  layers whose blob is missing: the scan stops with a message naming the layer.
- Windows images and layers.
- Scanning several images of one archive in one run (one `--image-ref` per run; a loop in the shell does it).
