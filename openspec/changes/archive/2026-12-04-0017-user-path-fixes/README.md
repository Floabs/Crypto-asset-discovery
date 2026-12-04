# 0017-user-path-fixes

Fixes found by running the documented user path (README + install.sh) in a fresh container: earlier scan
outputs are no longer scanned again, missing tools are named in the report, priority examples list each place
once, install.sh explains why syft/gitleaks were skipped and falls back when the GitHub API is rate-limited,
README covers minimal systems, update and uninstall.
