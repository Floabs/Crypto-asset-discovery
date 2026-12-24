## ADDED Requirements

### Requirement: syft runs offline and searches only package locations
The scanner SHALL run syft without network access by language toolchains, without writing outside the scan's output and temporary directories, and without package download caches, network and shared file systems, container storage, and directories and file types that never declare a package. Shared file systems left out SHALL be named in the report.

#### Scenario: Developer machine with a Go module cache
- GIVEN Go is installed and ~/go/pkg/mod holds many modules
- WHEN the sbom module runs
- THEN syft starts no `go` command, downloads nothing and reports no package from that cache

#### Scenario: Shared folder of a virtual machine
- GIVEN the host's drive is mounted at /mnt/hgfs
- WHEN the sbom module runs
- THEN syft does not read it and the report names /mnt/hgfs

#### Scenario: Package in several versions
- GIVEN the SBOM lists node-forge 0.10.0 and 1.3.1
- WHEN the inventory is written
- THEN one library entry names both versions and the absolute paths of the files that declare them

### Requirement: A slow syft run is visible and limited
The scanner SHALL stop syft after a time limit (60 minutes, `--syft-timeout MIN`, 0 = unlimited). The terminal SHALL show at least once per minute that a running syft or gitleaks is still active, for syft with its last finished step, and the duration of syft's steps SHALL be kept under raw/sbom/.

#### Scenario: Time limit
- GIVEN syft is still running after the time limit
- WHEN the limit is reached
- THEN syft is stopped, the scan continues and the report names the time limit as the reason for the missing SBOM
