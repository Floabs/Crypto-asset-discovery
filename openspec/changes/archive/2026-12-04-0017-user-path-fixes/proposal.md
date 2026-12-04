## Why

The CI E2E tests run install.sh in fresh containers of ten distributions, but always with prepared inputs. Walking
the documented user path once by hand (fresh Ubuntu 24.04 container, `git clone`, `sudo ./install.sh --run`, then
a second scan, `diff`, `merge`, `ssh`, `--image`, `--lang`, SARIF/HTML) found:

1. **A second scan reports the first scan's output.** `install.sh --run` writes into the current directory (the
   clone below `/home` or `/root`), which the default key/secret paths cover. The next scan reported the old
   `cbom.cdx.json` (five "password assignment" hits from finding texts) and the copy `raw/configs/openssl.cnf` as
   **P2 plaintext secrets, world-readable**; the same happened with `python3 -m pqcinv -o ausgabe/` in the
   checkout. gitleaks walks the tree itself and even saw the current scan's own `raw/` copies.
2. **Missing tools were silent.** The README's "without installation" path on a minimal system (no ssh, gpg,
   readelf, ss ...) produced a smaller report without saying why, contrary to the *Graceful degradation*
   requirement ("recorded as a note").
3. **Duplicate examples.** The priority table listed `/etc/ssl/certs/ca-certificates.crt` three times as
   examples (one bundle, many certificates).
4. **Misleading installer message.** When the GitHub API refused the version lookup (403: unauthenticated rate
   limit of 60 calls per hour and address, shared NAT, CI), install.sh logged "architecture/version unknown".
5. **gitleaks results were not filtered like the built-in rules.** With gitleaks installed (the install.sh
   default) the scan reported pqc-inventory's own code in `/opt/pqc-inventory/pqcinv` (rule tables), its
   `__pycache__` and the clone's `tests/` as P2 plaintext secrets; the built-in rules skip caches and binaries
   and rate test/vendor code P4.
6. **README gaps.** Minimal systems and containers have neither `git` nor `sudo`; where the output lands; how to
   pin syft/gitleaks versions; how to update and uninstall.

Everything else on the path worked: install, scan (root and unprivileged), `diff` exit codes, `ssh` with
`--merge` (also the error path with a wrong known_hosts entry), `--image` incl. multi-image archives (exit 3 and
`--image-ref`), `--lang en|auto`, HTML filter, CBOM strict CycloneDX 1.6 and SARIF 2.1.0 schema-valid.

## What Changes

- Every scan output directory gets a marker file `.pqc-inventory-output`. `RootFS.walk` does not descend into a
  directory holding the marker or both `cbom.cdx.json` and `summary.json` (outputs of older versions, fleet
  merges); results of external tools that walk by themselves (gitleaks) are dropped when they lie in this scan's
  output/temp directory or in such an earlier output (`RootFS.in_scan_output`). The report lists the skipped
  directories as a note, so a planted marker cannot hide a directory unnoticed.
- gitleaks findings pass the same file filter as the built-in rules (binary extensions, `node_modules`,
  `site-packages`, `.cache`, `.git/objects`, `__pycache__`) and get the same test/vendor classification (P4);
  on the live host the tool's own package directory is excluded from the scan.
- `system_info` notes missing core tools (openssl, ssh-keygen, gpg, readelf; on the live host also ssh, ss,
  gnutls-cli).
- Priority table examples are distinct places; the count stays per finding.
- install.sh: version lookup falls back to the redirect of `github.com/<repo>/releases/latest`; separate
  messages for unsupported architecture and unknown version, with the `*_VERSION` pin as remedy.
- README: Schnellstart covers output location, minimal systems without git/sudo (tarball), missing tools,
  version pinning, update, uninstall; output tree shows the marker.

## Capabilities

### Modified Capabilities
- `inventory-output`: earlier outputs are not scanned; priority examples are distinct places.
- `host-platform-support`: missing core tools are noted; installer version lookup fallback.
- `secret-detection`: gitleaks findings filtered and classified like the built-in rules.

## Impact

`pqcinv/rootfs.py`, `pqcinv/core.py`, `pqcinv/cli.py`, `pqcinv/output.py`, `pqcinv/scanners/secrets.py`,
`pqcinv/i18n.py`, `install.sh`, README, `tests/unit/test_user_path.py`. No new dependency. `merge`, `diff` and
`ssh` output file sets are unchanged (merge outputs are recognised by `cbom.cdx.json` + `summary.json`).

## Out of scope

- Restricting the permissions of the output directory (it is created with the caller's umask as before).
- summary.json keys (`by_priority` uses the fixed labels `P2 hoch` ... in every language; unchanged for
  compatibility).
