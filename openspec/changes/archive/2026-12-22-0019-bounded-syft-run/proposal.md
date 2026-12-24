## Why

After the excludes were fixed, syft ran on a real workstation for the first time and was stopped by its user after 40
minutes without any output. A scan of the same host without syft takes 14 minutes.

1. **syft's defaults are made for images and single projects.** With Go installed it runs `go list` for every go.mod it
   finds, including the thousands in a module cache, and lets Go download missing modules. That is slow, needs the
   network and writes to the scanned host. Measured on a module cache with 257 go.mod files: 63 s, without it 6 s.
2. **It hashes every file that belongs to a package**, which the inventory does not use, and opens every file below `/`
   once to detect its type. On a cold disk (227,000 files) the defaults did not finish within 200 s, 127 s of that
   before the first package was looked at.
3. **Nothing shows that the tool is still running**, and the limit was one hour.
4. The output of `pqc-inventory diff` was scanned as host material and gave the only "regression" of a comparison.

## What Changes

- syft runs without Go calls, with its cache in the scan's temporary directory, without file catalogers and without the
  download caches that the secret search already leaves out.
- syft searches for language packages only and skips source, documentation and media files, system directories without
  packages, container storage, and network and shared file systems (named in the report).
- The limit is 60 minutes, adjustable with `--syft-timeout`. While syft or gitleaks run, the terminal shows a line every
  minute, for syft with its last finished step.
- A directory that holds only `diff.md` and `diff.json` is skipped like an earlier scan output.
- Paths from the syft SBOM are absolute; a package found in several versions lists all of them.

## Capabilities

### Modified Capabilities

- `crypto-library-discovery`: syft runs offline and bounded
- `inventory-output`: outputs of `diff` are earlier outputs

## Impact

- `pqcinv/scanners/software.py`, `pqcinv/core.py`, `pqcinv/rootfs.py`, distro CI (SBOM of a live scan is asserted)
- Invariants: strengthens read-only (no module downloads, no cache in the home directory) and offline operation.
