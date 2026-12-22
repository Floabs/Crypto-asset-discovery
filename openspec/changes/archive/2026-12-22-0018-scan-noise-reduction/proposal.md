## Why

The first scan of a real, used workstation (Parrot, 4083 findings) listed 66 findings as P1 and 2096 as P2. Almost none
of them needed action, and the few that did were hard to find:

1. **Secrets are counted per line.** 2346 secret findings came from 257 files; one machine-generated file alone gave
   443 findings.
2. **Third-party code in download caches.** The Go module cache was reported as the user's own secrets, and a test key
   of the Go toolchain in there as P1 "private key readable by all users". `node_modules`, `site-packages` and
   `.cache` were already left out, but silently.
3. **Guesses rank like recognised tokens.** gitleaks' `generic-api-key` (a word like "key" next to a random-looking
   value) matched fingerprints in SBOM/CBOM files and algorithm listings and became P2.
4. **An application's CA bundle is not recognised.** 64 of the 66 P1 findings were certificates of one old copy of the
   Mozilla list in an application directory; only known trust-store paths counted as CA store.
5. **Expired certificates count as "in use".** A demo certificate that expired in 2006 and belongs to no service was P1.
6. **A comment became configuration.** `# Read up on ssl_ciphers to ensure a secure configuration.` (Debian's default
   site) was read as an nginx cipher list.
7. **syft failed without a reason.** The SBOM was 0 bytes, the report said only "syft returned no SBOM"; exit code and
   stderr were discarded.

## What Changes

- One secret finding per file and rule, with the number of matches and their lines (CBOM `pqc:count`, `pqc:lines`; CSV
  column `count`; report column).
- Download caches of Go, Cargo, rustup, npm, Maven, Gradle, pnpm, Yarn and NuGet are left out of the secret search;
  the report names every cache left out, also the ones skipped before. Key material in them is test material (P4).
- A match of a guessing rule is P3 "possible secret" outside configuration files and P4 inside an SBOM/CBOM document.
  Rules that recognise a token format keep their priority everywhere.
- A file with at least ten certificates, at least 90 % of them CAs, and no private key is a CA bundle: its CA
  certificates are trust anchors (P4). The report names each bundle with its number of expired certificates.
- An expired certificate with a broken algorithm that is attributed to no service is P3 "remove".
- nginx and HAProxy comments are removed before directives are read.
- syft and gitleaks failures are reported with their reason (exit code, signal, time limit, error line); syft's stderr
  is kept in `raw/sbom/`, an empty SBOM file is removed. commands.log records non-zero exit codes.
- `diff` folds the per-line secret findings of older scans, so an old and a new scan stay comparable.
- The path hint `certifi` matches only the Python package directory, no longer any directory `certificates/`.
- Version 0.2.0, so that `diff` states that the rules differ.

## Capabilities

### Modified Capabilities
- `secret-detection`, `key-material-inventory`, `quantum-risk-classification`, `service-crypto-configuration`,
  `crypto-library-discovery`, `inventory-output`

## Impact

`pqcinv/core.py`, `diff.py`, `output.py`, `sarif.py`, `i18n.py`, `scanners/{configs,keys,secrets,software}.py`, README,
`tests/unit/test_scan_noise.py`. No new dependency. All distribution families.

Invariants: *read-only* and *offline* unaffected. *No secret material*: the new outputs are counts, line numbers and
paths; gitleaks still runs with `--redact`. *Explainable*: every lowered priority has a reason of its own and stays in
all outputs, everything left out is named in the report. *Deterministic*: notes and lines are sorted.

SARIF: a secret's partial fingerprint now depends on file and rule instead of the line, so code-scanning tools see each
secret as new once.

## Out of scope

- Why syft failed on that host: unknown until a scan with this change reports the reason.
- Binaries with embedded public-key crypto (P2) and secrets in the user's own documents.
- A user-defined ignore list.
