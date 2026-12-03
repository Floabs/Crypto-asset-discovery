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

### Requirement: Offline scan of an unpacked image or root filesystem
With `--root DIR` the tool SHALL scan the directory tree as the root filesystem of another system without running it: every module reads the files below DIR, reports paths as seen inside that tree, and takes the OS id, family, package database, architecture, hostname and file owner names from the tree. Modules that need a running system SHALL be skipped with a note, and no network connection SHALL be opened. Without `--root`, or with `--root /`, the host itself is scanned as before.

#### Scenario: Debian image on any host
- GIVEN an unpacked Debian image with a dpkg database, /etc/os-release ID=debian and a world-readable RSA private key at /srv/app/key.pem
- WHEN pqc-inventory --root <dir> runs
- THEN the key is reported at /srv/app/key.pem with priority P1, libraries carry deb package purls, the metadata says os:family=debian, and the CBOM validates against CycloneDX 1.6

#### Scenario: Runtime skipped
- WHEN pqc-inventory --root <dir> -m runtime runs
- THEN no process list, port list or handshake is collected and the report notes that runtime probing does not apply to an image

#### Scenario: Owner names from the image
- GIVEN a file owned by uid 70 and the image's /etc/passwd maps uid 70 to postgres
- WHEN the file is reported
- THEN its owner is postgres regardless of the scanning host's user database

#### Scenario: rpm image without rpm on the host
- GIVEN an image with an rpm database and a host without the rpm tool
- WHEN the image is scanned
- THEN the scan completes without package attribution and the report notes the missing rpm tool

### Requirement: Confinement to the scanned root
In image mode every path SHALL be resolved inside the root: absolute symlink targets are resolved relative to the root, `..` never leaves the root, resolution stops after 40 symlinks, and only regular files are opened. A file outside the root SHALL never be read, listed or reported.

#### Scenario: Absolute symlink to a host file
- GIVEN the image contains /etc/ssl/private/host.pem -> /etc/ssh/ssh_host_ed25519_key and the image has no such file
- WHEN the image is scanned
- THEN the host's SSH key is not read and does not appear in any output file

#### Scenario: Escaping relative symlink and symlinked directory
- GIVEN the image contains /srv/leak -> ../../../../ and /etc/ssh -> /etc/ssh pointing at itself
- WHEN the image is scanned
- THEN no file outside the root is read and the scan terminates

#### Scenario: Symlink inside the image
- GIVEN /etc/ssl/certs/ca.pem -> /usr/share/ca-certificates/ca.crt and that file exists in the image
- WHEN the image is scanned
- THEN the certificate is inventoried from the image

#### Scenario: Special files
- GIVEN the image contains a FIFO named /etc/ssh/sshd_config and a device node under /srv
- WHEN the image is scanned
- THEN neither is opened and the scan does not block

### Requirement: Never execute image content
In image mode the tool SHALL NOT execute any file from the scanned tree and SHALL NOT use tools that describe the scanning host (ldconfig cache, openssl/ssh/gnutls/gpg algorithm lists, sshd -T, ssh -G, nginx -T, postconf, doveconf, systemctl, lsblk, /proc, uname) as facts about the image. Host tools that only parse a file from the tree MAY be used on the confined path.

#### Scenario: Planted binaries
- GIVEN the image contains executables usr/sbin/sshd, usr/bin/openssl and sbin/ldconfig that would write a marker file when run
- WHEN the image is scanned
- THEN no marker file exists afterwards
