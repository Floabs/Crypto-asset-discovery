## Decisions

1. **Switch off what is slow instead of raising the limit.** `SYFT_GOLANG_USE_PACKAGES_LIB=false` makes syft read go.mod
   itself. `GOPROXY=off` and `GOTOOLCHAIN=local` stay as a second barrier if a later syft calls Go elsewhere.
2. **Only `-file` is deselected.** Package catalogers outside the "language" group (conda, snap, binaries) also find
   crypto packages. System packages stay in the raw SBOM and are not taken over, the libs module covers them.
3. **Download caches are left out.** Packages in them are downloaded, not installed. Installed packages
   (`node_modules`, `site-packages`) stay in.
4. **15 minutes, no option.** A full scan of 227,000 files takes 26 s with these settings. If the limit is reached, the
   report names it and the file system heuristics still apply.
5. **The progress line goes to the terminal only**, so commands.log stays free of timing.
6. **`diff` output is recognised by its content, not by a marker.** `diff -o` may write into any existing directory; a
   marker there would hide that directory from later scans. Only a directory with nothing else in it is skipped.
