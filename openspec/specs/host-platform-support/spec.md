# host-platform-support Specification

## Purpose

Defines how the tool is installed and run on a host: supported distributions, privileges, package ownership and graceful degradation.

## Requirements

### Requirement: Installer
install.sh SHALL install the runtime prerequisites with the system package manager, optionally install syft and gitleaks from their official releases after verifying the published SHA-256 checksums, install the tool under /opt/pqc-inventory with a pqc-inventory command, and with --run start a scan.

#### Scenario: Checksum mismatch
- WHEN a downloaded release archive does not match its checksum
- THEN that tool is not installed and installation continues

### Requirement: Debian family
The tool SHALL support Debian-family hosts with dpkg as package database.

#### Scenario: Ubuntu
- WHEN the tool runs on Ubuntu 24.04
- THEN library and file ownership come from dpkg

### Requirement: Unprivileged runs
When not run as root the tool SHALL complete the scan and state which areas were not fully visible.

#### Scenario: Non-root
- WHEN run as a normal user
- THEN the report notes the missing /etc/shadow and sshd -T coverage

### Requirement: Graceful degradation
A missing optional tool SHALL lower coverage, be recorded as a note, and never abort the scan.

#### Scenario: No syft
- WHEN syft is not installed
- THEN the report notes that language packages were detected heuristically
