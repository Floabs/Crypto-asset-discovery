## Decisions

1. **Switch off what is slow instead of raising the limit.** `SYFT_GOLANG_USE_PACKAGES_LIB=false` makes syft read go.mod
   itself. `GOPROXY=off` and `GOTOOLCHAIN=local` stay as a second barrier if a later syft calls Go elsewhere.
2. **Language catalogers plus conda.** System packages and shared libraries are covered by the libs module. Leaving out
   file types and directories gave the same 51 crypto packages on the test host.
3. **Download caches are left out.** Packages in them are downloaded, not installed. Installed packages
   (`node_modules`, `site-packages`) stay in.
4. **60 minutes and an option.** A first version stopped after 15 minutes and lost a run that was still working on a real
   workstation. 227,000 files take 38 s on a cold disk with these settings; the step durations in `raw/sbom/` show what
   is slow elsewhere. If the limit is reached, the report names it and the file system heuristics still apply.
5. **The progress line goes to the terminal only**, so commands.log stays free of timing.
6. **`diff` output is recognised by its content, not by a marker.** `diff -o` may write into any existing directory; a
   marker there would hide that directory from later scans. Only a directory with nothing else in it is skipped.
