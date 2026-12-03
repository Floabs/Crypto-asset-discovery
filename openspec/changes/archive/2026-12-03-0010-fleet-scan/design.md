## Context

A scan writes one CycloneDX 1.6 CBOM per host (`pqcinv/output.py` `build_cbom`). Finding bom-refs are content based
(`kind:sha1(key)[:12]`, key per scanner: certificate fingerprint, key path + public key, protocol/config name +
path, binary path, secret path + line + rule), algorithms are `algo:<name>`, libraries `lib:<name>`. The host is
`metadata.component` with bom-ref `host`. `pqc-inventory diff` (0006, `pqcinv/diff.py`) already loads, validates and
extracts CBOMs; the merge reuses its loader helpers.

## Decisions

1. **CBOM as the only input, pqc-inventory CBOMs only.** Same reasoning as 0006: the CBOM carries status, priority,
   reason, evidence and host metadata. A CBOM without `pqc-inventory` in `metadata.tools` is an input error: the
   fleet report ranks by `pqc:priority`, which other tools do not write. A merged fleet CBOM (its metadata component
   carries `pqcinv:fleet-hosts`) is rejected too, because merging merges would nest provenance (out of scope).
2. **Input forms.** A CBOM file, a scan directory (its `cbom.cdx.json`), or a parent directory whose immediate
   subdirectories contain `cbom.cdx.json` (sorted by name; not recursive; the output directory itself is skipped so
   re-running into `fleet/merged` works). A parent directory without any scan is an input error.
3. **Host identity.** Hosts are ordered by (host name, scan timestamp, content hash), so argument order never
   matters. A host's label is its host name; a second scan with the same host name gets the label `name#2` and a
   caveat (repeated scan of one host, or cloned machines - the tool cannot tell, so it keeps both). An input whose
   bytes (canonical JSON) equal an earlier input is skipped with a caveat (same directory given twice). Empty or
   missing host names become `host`.
4. **Dedupe by content.** A component's identity is (bom-ref, canonical JSON of the component without `evidence`).
   Equal identity on several hosts = one merged component. The same bom-ref with different content yields one
   component per variant: the variant found on the first host (in host order) keeps the original bom-ref, every
   further variant gets `<bom-ref>@<host label>` of its first host. Rationale: the original ref stays stable for
   the common case, so `pqc-inventory diff` of two fleet merges matches findings by ref; a variant is a real
   per-host difference (other settings, other version, other priority) and must not be hidden.
   Exception: **algorithms** (`assetType` algorithm) are merged by bom-ref regardless of content, because every
   other component points to `algo:<name>` and splitting them would break those references. Different content
   means different classification rules (tool versions); the variant with the worst status wins and a caveat names
   the algorithm.
   **Host-specific usage is not identity.** Some properties describe how a host uses a component, not the component:
   on algorithms `pqc:found_by`, `pqc:raw_names` and `algorithmProperties.implementationPlatform`, on libraries
   `pqc:linked_by_binaries` and `pqc:loaded_by_processes`. They are left out of the identity and combined (union,
   sum for the binary count; platform = the common value, else `generic`). Without this every real fleet reported
   false algorithm conflicts and split every library per host (found by the review gate). Algorithms used by a
   finding on a host (found_by other than `library`) list those hosts in `pqc:used_on_hosts`; the report separates
   algorithms in use from algorithms only offered by libraries, like the per-host report.
5. **Provenance in three places.** (a) Each host is a component `type: operating-system`, bom-ref `host:<label>`,
   with the source host properties plus `pqcinv:scan-timestamp`, `pqcinv:tool-version`, `pqcinv:source-serial`.
   (b) A dependency `host:<label> dependsOn` every non-algorithm component found on that host - the CycloneDX way to
   say "belongs to". (c) Human-friendly copies on every merged component: `pqc:hosts` (labels, sorted, comma
   separated), `pqc:host_count`, and evidence locations rewritten to `<label>:<path>` (scp style), capped at 1000
   per component with `pqc:occurrences_omitted` when capped.
6. **References stay valid.** Every bom-ref is unique (generated refs are checked against all refs and suffixed
   `#n` on a clash). Dependencies of each source are mapped through that host's ref map (original ref -> merged
   ref), unioned per merged ref, and a target that does not exist in the merged CBOM is dropped. References inside
   component content (`signatureAlgorithmRef`, `algorithmRef`, `cryptoRefArray`, cipher suite algorithms) all point
   to `algo:` refs, which never change (decision 4).
7. **Metadata.** `metadata.component` is `type: platform`, bom-ref `fleet`, name from `--name` (default `fleet`),
   properties `pqcinv:fleet-hosts` and `pqc:summary` (the summary.json counts). `metadata.timestamp` = the newest
   valid scan timestamp (not "now"), `serialNumber` = UUIDv5 over the sorted input content hashes, tools =
   pqc-inventory of the merging run. Same inputs, same bytes.
8. **Fleet priorities.** Report order: priority (P1 first, OK last), then number of hosts (desc), then status
   severity, kind, name, ref. "Fix once, clear N hosts" is the ranking an operator needs. Each table shows at most 200
   rows per priority with a "n of m shown" line; the CBOM always has everything.
9. **Exit codes like diff.** 0 = merged, no P1; 1 = merged, at least one P1 finding in the fleet; 2 = usage or input
   error (argparse already uses 2). The scan's own "2 = P1" belongs to a different command.
10. **Untrusted input.** Inputs are files from other machines. Loading uses the 0006 loader (size of the input is
    the operator's choice; invalid JSON, deep nesting, non-UTF-8 -> exit 2, never a traceback). Every field that
    the merge reads is type-checked; a wrong type is an input error naming the file. Every value placed in
    report.md goes through the 0006 Markdown escaper (one line, no control characters, no HTML, no links, no table
    breaks). Strings are copied into JSON unchanged (JSON encoding is safe). Validity of the merged CBOM: if every
    input validates against CycloneDX 1.6, the merge does too (tested with real scans and with hostile but
    schema-valid values).
11. **Output directory.** Default `./pqc-inventory-fleet-<date>`, like the scan. The merge refuses an output
    directory that would overwrite an input (also a scan subdirectory of an expanded parent directory) and an output
    directory equal to an expanded parent directory (its fleet CBOM would turn the parent into a "scan" for later
    runs). A subdirectory that holds an earlier fleet output is skipped silently when it is the output directory and
    with a caveat otherwise. The same file reached by several paths (realpath) counts once without caveat; different
    files with identical content count once with a caveat.
12. **Language.** `--lang de|en` for report.md; texts live in `pqcinv/i18n.py` (UI) with German as message id, so the
    i18n coverage test checks them. Priority reasons from the scans go through `Translator.text` like in 0006.
    cbom.cdx.json and summary.json are language-neutral.

13. **Hardening from the security review gate.** Host labels keep only `[A-Za-z0-9._-]` (other characters become
    `_`; the real name stays the host component's name), so a host called `evil, db01` cannot appear as `db01` in
    `pqc:hosts` or in `label:/path` locations. An algorithm conflict is resolved by worst status, then the form found
    on most hosts, then the first host: one host can make a status worse but cannot rename or reclassify the basis
    of an algorithm for the fleet. Report cells additionally neutralise emphasis (`*`, `_`, `~`) and GFM autolinks
    (`://`, `www.` split by U+2060). Input text longer than 512 characters is not run through the translation
    templates (their regexes are slow on crafted text). Unexpected value types or out-of-range timestamps end in
    exit 2 with a message, never a traceback or exit 1; error messages carry no control characters.
    `diff._when` now returns None for timestamps that overflow `datetime` (also fixes `diff`).

## Risks / Trade-offs

- Content-based dedupe splits a finding into variants when any property differs, including file owner or the list
  of programs using a key. That is intended (the risk can differ) but can produce more rows than "one per ref".
  Cost noted; a looser identity is a reversible follow-up.
- Labels `name#2` are positional: adding a third scan of the same host name can shift labels. The caveat says so.
- No external tools are used, so there is no fallback to describe.
