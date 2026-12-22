## ADDED Requirements

### Requirement: syft runs offline and bounded
The scanner SHALL run syft without network access by language toolchains, without writing outside the scan's output and temporary directories, and without package download caches. It SHALL stop syft after 15 minutes and SHALL show on the terminal at least once per minute that a running syft or gitleaks is still active.

#### Scenario: Developer machine with a Go module cache
- GIVEN Go is installed and ~/go/pkg/mod holds many modules
- WHEN the sbom module runs
- THEN syft starts no `go` command, downloads nothing and reports no package from that cache

#### Scenario: Time limit
- GIVEN syft is still running after 15 minutes
- WHEN the limit is reached
- THEN syft is stopped, the scan continues and the report names the time limit as the reason for the missing SBOM

#### Scenario: Package in several versions
- GIVEN the SBOM lists node-forge 0.10.0 and 1.3.1
- WHEN the inventory is written
- THEN one library entry names both versions and the absolute paths of the files that declare them
