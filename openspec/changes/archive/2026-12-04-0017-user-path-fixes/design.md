## Decisions

1. **Marker plus legacy rule.** A marker file is explicit and cheap (no extra stat: `walk` already has the file
   names of each directory). Outputs of earlier versions have no marker, so a directory with both `cbom.cdx.json`
   and `summary.json` counts as well; this also covers `merge` outputs without changing merge's file set
   (spec: exactly cbom.cdx.json, report.md, summary.json). A lone `cbom.cdx.json` (an application's SBOM) does
   not count.
2. **Transparency over silence.** Anyone who can write a directory could drop the marker to hide it from the
   inventory. The report therefore names every skipped directory (`Fruehere pqc-inventory-Ausgaben nicht
   gescannt (N): ...`); the scan's own output directory is excluded as before and not listed.
3. **External walkers.** gitleaks gets the whole root; its findings are filtered afterwards with
   `RootFS.in_scan_output`, which walks up the guest path once per directory (cached) and works in image mode
   through `resolve`.
4. **diff/merge/ssh unchanged.** `diff -o` keeps "diff.md and diff.json and nothing else"; ssh host
   directories carry the marker because they are scan outputs.
5. **Installer fallback.** The release redirect needs no API quota; the `*_VERSION` variables stay the way to pin.
