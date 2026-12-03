# host-platform-support Specification

## Purpose

Defines how the tool is installed and run on a host: supported distributions, privileges, package ownership and graceful degradation.

## Requirements

### Requirement: Installer
install.sh SHALL install the runtime prerequisites with the system package manager (apt, dnf or yum, zypper, pacman or apk), optionally install syft and gitleaks from their official releases after verifying the published SHA-256 checksums, install the tool under /opt/pqc-inventory with a pqc-inventory command, and with --run start a scan.

#### Scenario: Checksum mismatch
- WHEN a downloaded release archive does not match its checksum
- THEN that tool is not installed and installation continues

#### Scenario: Fedora
- GIVEN a Fedora host with dnf
- WHEN install.sh --no-external runs as root
- THEN the prerequisites are installed with dnf and the pqc-inventory command works

#### Scenario: Alpine without bash
- GIVEN an Alpine host where only /bin/sh exists
- WHEN sh install.sh --no-external runs as root
- THEN installation completes using apk

#### Scenario: Old system Python
- GIVEN the system python3 is older than 3.8
- WHEN install.sh runs
- THEN a Python >= 3.8 is used for the pqc-inventory command, or installation stops with a clear message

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

### Requirement: Supported distribution families
The tool SHALL install and scan on the Debian, RHEL/Fedora, SUSE, Arch and Alpine families with the same capabilities, differing only where a family lacks a tool.

#### Scenario: Same result quality
- GIVEN a fresh container of any supported family with the test fixtures
- WHEN install.sh and a full root scan run
- THEN the world-readable RSA key is P1, libraries carry package purls and the CBOM validates against CycloneDX 1.6

### Requirement: Distribution detection
The tool SHALL report the operating system id, its family derived from os-release ID and ID_LIKE, and the package database found on disk.

#### Scenario: Rocky Linux
- GIVEN /etc/os-release has ID="rocky" and ID_LIKE="rhel centos fedora"
- WHEN a scan runs
- THEN the family is rhel and the package database is rpm

#### Scenario: Unknown distribution
- GIVEN no known package database exists
- WHEN a scan runs
- THEN the scan completes without package attribution and the report notes it

### Requirement: Package ownership across package databases
File ownership and package versions SHALL come from the package database present on the host (dpkg, rpm, pacman or apk), read without modifying it, including merged-/usr path variants.

#### Scenario: Arch library
- GIVEN /usr/lib/libcrypto.so.3 is listed in the files of the pacman package openssl
- WHEN the owner of /lib/libcrypto.so.3 is looked up
- THEN the package is openssl with its installed version
