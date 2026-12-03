## Context

0008 gave the scanner a confined file-system facade (`RootFS`) and an image mode (`--root DIR`). What is missing
is turning an image *file* into such a directory. Container runtimes do this with an "applier" (containerd
`archive.Apply`, umoci `layer.UnpackLayer`); the scanner cannot depend on either (invariant 4) and must not run
as root just to preserve owners. The archive is untrusted input in every byte: index, manifests, config and
every layer tar.

## Goals / Non-Goals

- Goals: `--image PATH` for the common image file formats; the unpacked tree equals what a runtime would show
  (layer order, whiteouts, modes, owners); unpacking cannot write, link or read outside its private staging
  directory; bounded disk and memory use; no root needed for faithful owners and modes.
- Non-goals: registry access, signatures, encrypted layers, Windows layers, multiple images per run.

## Decisions

### D1 Separate module, then the unchanged 0008 path
`pqcinv/ociimage.py` turns the input into a staging directory plus a metadata map and an image description;
`cli.py` hands the staging root to `Context(root=...)`. Every scanner keeps using `ctx.fs` and needs no change.
Alternative rejected: teaching `RootFS` to read straight from the tar (no unpacking). Scanners hand confined
paths to host tools (`readelf`, `openssl`, `syft`, `gitleaks`), which need real files, and whiteouts across
layers need a merged view anyway.

### D2 Accepted inputs, detected by content, not by name
- Directory with `oci-layout` + `index.json` -> OCI image layout (`skopeo copy ... oci:DIR`, `docker save`
  >= 25 unpacked, `podman save --format oci-dir`).
- Directory with `manifest.json` -> unpacked Docker archive.
- Regular file -> tar (any compression `tarfile` detects) containing either of the two; `docker save`,
  `podman save` (docker-archive and `--format oci-archive`), `skopeo copy ... oci-archive:` and
  `docker save | gzip`.
When both `index.json` and `manifest.json` exist (Docker >= 25), the OCI index wins because its descriptors
carry digests for every blob.

### D3 Reading the input is confined too
An OCI layout directory is read through `RootFS(layout)`: `blobs/sha256/<hex>` that is a symlink to a host file
is re-rooted, a FIFO or device is never opened. Digests are validated against `^sha256:[a-f0-9]{64}$` /
`^sha512:[a-f0-9]{128}$` before being turned into a path. Members of a tar input are resolved by tarfile
inside the archive only. JSON documents are size-capped (index/manifest 4 MiB, config 16 MiB).

### D4 Integrity: every digest is checked
Index-referenced manifests, configs and layer blobs are hashed while they are read and compared with their
descriptor digest; the decompressed layer stream is hashed and compared with the config's `rootfs.diff_ids`
(the only check available for the legacy Docker format, whose `manifest.json` carries no digests). A mismatch
stops the scan: an inventory of a corrupt or tampered archive would be worthless. Cost: one SHA-256 pass over
data that is read anyway.

### D5 Applier semantics: containerd's, made order-independent
Layers are applied in manifest order into one tree (containerd `archive.Apply` model). Per entry:
1. Name: `posixpath.normpath("/" + name)` - `..` is clamped at the image root, like a runtime does.
2. Parent: resolved with `RootFS(staging).resolve()` (RESOLVE_IN_ROOT semantics from 0008): a lower-layer
   symlink as parent (`/lib -> usr/lib`) is followed *inside* the tree, so the result matches the runtime
   view and can never leave the staging directory. Missing parents are created as directories; a non-directory
   parent skips the entry (counted in a note).
3. Final component: never followed. An existing entry is removed (directories recursively) unless both old
   and new are directories (then only metadata is updated).
4. Type: regular file (`O_CREAT|O_EXCL|O_NOFOLLOW`, streamed), directory, symlink (target stored verbatim;
   every later read resolves it in-root through `RootFS`), hardlink (target resolved like a parent plus final
   component unfollowed; must be a regular file or symlink inside the tree, `os.link` with copy fallback).
   Character/block devices, FIFOs and unknown types are never created; counted in a note.
Whiteouts: `.wh.<name>` removes `<name>` from lower layers, `.wh..wh..opq` removes everything below the
directory that came from lower layers. Tar entries of one layer can come in any order, so each layer keeps the
set of paths it has written (entries and the parents they implied); a whiteout never deletes a path of its own
layer. This is the OCI image-spec rule ("whiteouts apply to lower layers only") without a second pass over the
layer.

### D6 Metadata map instead of chown/chmod
Unprivileged scans are common (CI). On disk every directory is `0700` and every file `0600` (`0700` if any
execute bit was set, so `syft` and the binary scan see executables); set-id bits are never written. The image's
real `st_mode` permission bits, uid and gid are kept in a map `host path -> (mode, uid, gid)` that
`RootFS.lstat/stat` overlay on the `os.lstat` result. Effect: owner names (from the image's `/etc/passwd`),
`world_readable` (P1 keys) and set-id bits are identical for root and non-root scans, and no file in the host's
temp directory ever becomes set-id or owned by another user. Cost: one tuple per entry (~100 bytes; 100k files
= ~10 MB). Reversible: the map is optional; without it `RootFS` behaves exactly as in 0008.

### D7 Resource caps
- Unpacked bytes: `--image-max-gb` (default 16 GiB) counted over regular-file payload; exceeding it stops
  the scan with a message naming the option. The staging directory lives below `$TMPDIR` (documented).
- Decompressed bytes of all layers together: the same limit plus 256 MiB and 1.5 KiB per entry (headers,
  padding), so one blob listed 1,000 times or a zero-filled padding member cannot burn hours of CPU.
- A compressed outer archive (`docker save | gzip`) is decompressed once into a private file under the same
  limit; tarfile would otherwise re-decompress it from the start for every member it seeks back to.
- Extended headers (PAX, GNU long name/link) above 1 MiB are refused before tarfile reads them into memory
  (tarfile reads them in one piece).
- Path resolution: at most 4,096 components per resolution (`RootFS`, also protects `--root`) and 64 steps
  per entry on average over the whole image (long chained symlink targets).
- Opaque whiteouts: a directory is made opaque at most once per layer, markers below an already opaque
  directory are no-ops (otherwise N markers cost N x layer size).
- Depth: entries more than 256 directories deep are skipped with a note (recursive `shutil.rmtree` before
  Python 3.13 would fail to clean up a 1,900-level tree).
- Entries: at most 2,000,000 per image (inode bomb). JSON documents: size caps (D3). Layers: at most 1,000.
A cap stops the scan (exit 3) instead of producing a silently partial inventory.

### D8 Compression by magic bytes
The descriptor media type is advisory (Docker writes `.tar` media types for gzip blobs in some versions). The
first bytes decide: gzip `1f 8b`, bzip2 `BZh`, xz `fd 37 7a 58 5a 00`, zstd `28 b5 2f fd`, otherwise plain
tar. zstd: `compression.zstd` (Python >= 3.14), else the optional `zstd -dc` host tool reading the blob from a
private copy (it only parses data, like `readelf`), else the scan stops with a message suggesting
`skopeo copy --dest-compress-format gzip`. Encrypted layer media types (`+encrypted`) stop the scan.

### D9 Image selection
Candidates are the manifests reachable from `index.json` (nested indexes expanded) whose blob exists in the
layout, or the entries of `manifest.json`. `--image-ref` matches a candidate's names (`RepoTags`,
`org.opencontainers.image.ref.name`, `io.containerd.image.name`, also with the `docker.io/library/` prefix
stripped) or a digest prefix (`sha256:abcd...`). `--platform` filters by `os/arch[/variant]` from the
descriptor or the config. Exactly one candidate must remain; otherwise the CLI exits with code 2 and lists
the candidates (ref, platform, digest) so the user can pick one. Asking instead of guessing (e.g. "host
architecture") keeps results deterministic across scanning hosts (invariant 3).

### D10 Labels and provenance
The scanned root is a temporary path; it must never appear in output (0008 rule). In image mode the CLI passes
an image description (ref, manifest digest, platform, input file name) to the context: the default output name
and the hostname fallback use the ref (or the input file name), the console note names the input file, and the
CBOM metadata gets `pqcinv:scan-target=image`, `pqcinv:image-ref`, `pqcinv:image-digest`,
`pqcinv:image-platform`. If the image has no `/etc/hostname`, the hostname is the ref; architecture falls back
to the config's `architecture` when the image has no ELF `/bin/sh` (scratch/distroless).

### D11 Lifecycle and exit code
The staging directory is created with `mkdtemp` (`0700`) before the context and removed in a `finally` that
also covers `KeyboardInterrupt`, SIGTERM/SIGHUP (turned into `SystemExit` while `--image` runs) and unpack
errors. Unpack errors (`ImageError`, also malformed JSON shapes or headers) exit with code **3** and a
translated one-line message, before any output directory is created. Exit 2 stays "P1 findings exist", so a CI
gate can tell a tampered image from a risky one (argparse usage errors keep their exit 2, as before).

### D12 Whiteout names and integrity gaps (review gate)
- `.wh.`, `.wh..` and `.wh...` would name the directory itself or its parent: skipped with a note (containerd
  rejects them as invalid whiteouts).
- A plain whiteout of a directory that the same layer already wrote below keeps the layer's entries and
  removes only lower-layer content (same walk as an opaque marker): order-independent like D5.
- Legacy Docker archives carry no layer digests; without `rootfs.diff_ids` in the config the input is refused
  instead of being scanned unverified (`manifest.json` itself carries no digest in that format, so the chain
  starts at the config).
- A 0-byte layer blob is an empty layer (as in containerd).
- `--image-ref sha256:<prefix>` matches the index, manifest and config digests, so the ID shown by
  `docker images` works with both the containerd and the classic image store.

## Risks / Trade-offs

- Applier semantics differ slightly between runtimes for pathological layers (e.g. a lower symlink parent and
  an upper entry below it: containerd writes through the symlink, overlay2 shows an upper directory). We follow
  containerd (D5) and document it; both are confined.
- TOCTOU on the staging tree is not a concern: it is private (`0700`) and only this process writes it.
- Disk use equals the unpacked image size; the cap and `$TMPDIR` are the controls.

## Migration Plan

New option only; `--root` and host scans are unchanged except for a hint when `--root` points at an image
layout.
