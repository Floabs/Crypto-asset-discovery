## MODIFIED Requirements

### Requirement: Graceful degradation
A missing optional tool SHALL lower coverage, be recorded as a note, and never abort the scan. Missing core tools (openssl, ssh-keygen, gpg, readelf; on the live host also ssh, ss, gnutls-cli) SHALL be named together in one note.

#### Scenario: No syft
- WHEN syft is not installed
- THEN the report notes that language packages were detected heuristically

#### Scenario: Run without installation on a minimal system
- GIVEN none of the core tools is on PATH
- WHEN `python3 -m pqcinv` scans the host
- THEN the scan completes and the report names openssl, ssh-keygen, gpg, readelf, ssh, ss and gnutls-cli as not installed

## ADDED Requirements

### Requirement: Installer release lookup
When install.sh cannot determine the newest syft or gitleaks release through the GitHub API, it SHALL try the release redirect of github.com, and if that fails too, skip the tool with a message that names the version variable to pin it; an unsupported architecture SHALL be reported as such.

#### Scenario: API rate limit
- GIVEN the GitHub API answers 403 to the version lookup
- WHEN install.sh runs with external tools
- THEN the version is taken from the releases/latest redirect, or the tool is skipped with a message naming SYFT_VERSION or GITLEAKS_VERSION, and installation continues
