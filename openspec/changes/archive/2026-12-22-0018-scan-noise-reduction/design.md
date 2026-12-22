## Decisions

1. **Aggregate, do not cap.** One finding per (file, rule) keeps every place to look at. A cap per file would hide
   matches; the count and the lines show how many there are. The first line stays in `pqc:line` and in SARIF.
2. **Download caches are skipped for secrets, demoted for keys.** Token-like strings in third-party source are never
   the host's credentials, and `node_modules`/`site-packages` already worked this way. The credential files of the same
   tools lie outside the cache (`~/.m2/settings.xml`, `~/.cargo/credentials.toml`) and are still scanned. Keys stay
   listed as test material: an inventory should show them. `pkg/mod` counts only with the `module@version` layout,
   because a project can have a directory of that name.
3. **Guessing rules by kind of file, not by content of the match.** gitleaks output is redacted, so the value cannot be
   judged. A configuration file (or any file in /etc) keeps P2: there "key = random" usually is a key, and the
   built-in password rule rates it the same. SBOM/CBOM documents are recognised by their format marker, not by name.
   SARIF files and reports of secret scanners are not on the list, because they can quote real secrets.
4. **CA bundle by content.** Paths cannot be listed for every application. Ten certificates separate a bundle from a
   server chain (two to five). X.509 v1 roots have no CA flag, so self-signed counts as CA. A private key in the file
   or a certificate that is no CA is never covered. Evidence of use (configuration references in another file, live
   handshakes) is collected over all places of a certificate and decided in `prioritize()`, after every module ran, so
   neither the read order nor the module order matters.
5. **Expired and unused is P3, not P4.** It is harmless but should be removed. Live certificates and certificates
   attributed to a service stay P1.
6. **Comments.** `#` starts a comment in nginx and HAProxy only at the beginning of a word and outside quotes; the
   removal follows that instead of cutting every line at `#`.
7. **No `-q` for syft.** Its warnings are the only explanation of a partial SBOM. There is no automatic retry: a second
   run after an out-of-memory kill would most likely fail as well.
8. **`diff` reads old scans.** Without folding, every aggregated secret would appear as new P2 (a regression) next to
   thousands of removed ones. Folding uses the new bom-ref; the counts per priority stay those of the old scan's own
   summary. Fleet CBOMs (`host:/path`) are not folded: their entries belong to different hosts.

9. **A growing count is a regression.** Aggregation would otherwise hide a new password in a file that already has one.

## Review gates

Two independent reviews (correctness and spec; security and end-to-end): 17 findings, all fixed with regression tests.
The worst: the `diff` command rejected older scans (the unit test had bypassed the command), and certificates in use
(live, DER, symlink) could be rated as expired-unused or as trust anchors.

Fallbacks: no new external tool. Without gitleaks the built-in rules run as before; without syft the file system
heuristic runs as before.
