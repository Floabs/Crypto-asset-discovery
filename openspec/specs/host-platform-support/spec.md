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
A missing optional tool SHALL lower coverage, be recorded as a note, and never abort the scan. Missing core tools (openssl, ssh-keygen, gpg, readelf; on the live host also ssh, ss, gnutls-cli) SHALL be named together in one note.

#### Scenario: No syft
- WHEN syft is not installed
- THEN the report notes that language packages were detected heuristically

#### Scenario: Run without installation on a minimal system
- GIVEN none of the core tools is on PATH
- WHEN `python3 -m pqcinv` scans the host
- THEN the scan completes and the report names openssl, ssh-keygen, gpg, readelf, ssh, ss and gnutls-cli as not installed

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

### Requirement: Scan of an image archive or OCI layout
With `--image PATH` the tool SHALL accept an OCI image layout (directory or tar, optionally compressed) or a Docker/Podman save archive (legacy `manifest.json` format or OCI layout), apply the selected image's layers in order and scan the result exactly like `--root` (0008): nothing from the image is executed, runtime probing is skipped, no network connection is opened. `--image` and `--root` SHALL be mutually exclusive.

#### Scenario: docker save archive
- GIVEN `docker save app:1.4 -o app.tar` of a Debian-based image with a world-readable RSA private key at /srv/app/key.pem
- WHEN pqc-inventory --image app.tar runs
- THEN the key is reported at /srv/app/key.pem with priority P1, libraries carry deb package purls, the CBOM validates against CycloneDX 1.6, and no temporary directory remains

#### Scenario: OCI layout directory
- GIVEN an OCI image layout directory written by `skopeo copy docker://app:1.4 oci:layout`
- WHEN pqc-inventory --image layout runs
- THEN the same findings are reported as for the docker save archive of that image

#### Scenario: Whiteouts
- GIVEN layer 1 adds /etc/ssl/private/old.pem and /opt/legacy/key.pem, and layer 2 contains /etc/ssl/private/.wh.old.pem and /opt/legacy/.wh..wh..opq
- WHEN the image is scanned
- THEN neither file is reported

#### Scenario: Owners and modes without root
- GIVEN a layer entry /srv/app/key.pem with mode 0644 owned by uid 70, and the image's /etc/passwd maps uid 70 to postgres
- WHEN a non-root user scans the image
- THEN the key is reported as world-readable and owned by postgres

#### Scenario: zstd layer without a decompressor
- GIVEN an image whose layer is zstd-compressed, Python < 3.14 and no zstd tool on the host
- WHEN the image is scanned
- THEN the tool exits with code 3 and a message naming the layer and how to recompress it, and writes no partial inventory

### Requirement: Private temporary unpack directory
Layers SHALL be unpacked into a private (mode 0700) temporary directory that is removed when the scan ends, also on errors and interrupts. Its path SHALL NOT appear in any output file.

#### Scenario: Interrupted scan
- WHEN a scan of an image archive is interrupted with Ctrl-C or stops on an unpack error
- THEN the temporary unpack directory no longer exists

#### Scenario: Terminated scan
- WHEN a scan of an image archive receives SIGTERM or SIGHUP
- THEN the temporary unpack directory no longer exists

#### Scenario: No temporary path in output
- WHEN an image archive is scanned
- THEN none of cbom.cdx.json, report.md, report.html, findings.sarif, findings.csv, summary.json and commands.log contains the temporary unpack directory

### Requirement: Safe layer unpacking
Unpacking SHALL never create, modify, link or read a file outside its temporary directory, whatever a layer contains: names and parent symlinks are resolved inside the image root, the final component is never followed, hardlinks only target entries inside the tree, device nodes, FIFOs and sockets are never created, and set-id bits are never set on disk.

#### Scenario: Path traversal names
- GIVEN a layer with entries ../../escape.txt and /../../etc/escape.txt
- WHEN the image is unpacked
- THEN both land inside the image root (as /escape.txt and /etc/escape.txt) and nothing is written outside the temporary directory

#### Scenario: Write through a symlinked parent
- GIVEN layer 1 contains /etc/cron.d -> /<host directory> and layer 2 contains /etc/cron.d/evil
- WHEN the image is unpacked
- THEN the host directory is unchanged and /etc/cron.d/evil exists inside the image root only

#### Scenario: Hardlink to a host file
- GIVEN a layer with a hardlink entry /srv/shadow -> /etc/shadow and no /etc/shadow in the image, and a hardlink entry /srv/up -> ../../../../etc/passwd
- WHEN the image is unpacked
- THEN no host file is linked or read, and the entries are skipped with a note

#### Scenario: Malformed whiteout names
- GIVEN a layer with entries .wh., .wh.. and .wh... at the top level and in a subdirectory
- WHEN the image is unpacked
- THEN nothing is removed, neither in the image nor next to the temporary directory, and the entries are skipped with a note

#### Scenario: Device nodes and FIFOs
- GIVEN a layer with a block device /dev/sda, a character device /srv/mem and a FIFO /etc/ssh/sshd_config
- WHEN the image is unpacked
- THEN none of them is created and the scan does not block

### Requirement: Unpacking limits and integrity
Unpacked size, decompressed bytes, entry count, extended header size and path-resolution work SHALL be capped, and every blob digest and layer diff id SHALL be verified. A violated cap or digest SHALL stop the scan with exit code 3 and no inventory.

#### Scenario: Decompression bomb
- GIVEN a layer that unpacks to more than the --image-max-gb limit
- WHEN the image is unpacked
- THEN the tool stops with exit code 3 and a message naming --image-max-gb, and the temporary directory is removed

#### Scenario: Oversized extended header
- GIVEN a layer whose PAX header is larger than 1 MiB
- WHEN the image is unpacked
- THEN the header is refused before it is read into memory and the tool exits with code 3

#### Scenario: Symlink chains
- GIVEN 40 chained symlinks with 4 KB targets and many entries below the first one
- WHEN the image is unpacked
- THEN path resolution stops at its work limit and the tool exits with code 3 instead of running for hours

#### Scenario: Tampered layer
- GIVEN an OCI layout whose layer blob does not match its descriptor digest
- WHEN the image is scanned
- THEN the tool exits with code 3 naming the digest mismatch

### Requirement: Image selection
When the input holds more than one image or platform, the tool SHALL scan only the image selected with `--image-ref` (tag, reference name, or a prefix of the index, manifest or config digest, so the ID that `docker images` shows works) and `--platform OS/ARCH[/VARIANT]`; if the selection is not unique it SHALL exit with code 3 and list the candidates instead of guessing.

#### Scenario: Two images in one archive
- GIVEN `docker save app:1.4 db:16 -o both.tar`
- WHEN pqc-inventory --image both.tar runs without --image-ref
- THEN it exits with code 3 and lists app:1.4 and db:16; with --image-ref db:16 it scans the db image

#### Scenario: Multi-platform layout
- GIVEN an OCI layout with linux/amd64 and linux/arm64 manifests of one image
- WHEN pqc-inventory --image layout --platform linux/arm64 runs
- THEN the arm64 layers are scanned and the CBOM records pqcinv:image-platform=linux/arm64

### Requirement: Scan several hosts over SSH
`pqc-inventory ssh HOST...` SHALL run the unchanged read-only scan on every named host through the operator's OpenSSH client in batch mode and SHALL collect each host's complete scan output into `DIR/<host>/`, the layout `pqc-inventory merge DIR` reads. It SHALL never prompt for, ask for or store a credential. Options after `--` SHALL be passed to every scan, except an output directory.

#### Scenario: Two hosts collected and merged
- GIVEN two hosts reachable with the operator's SSH key and Python >= 3.8 on both
- WHEN pqc-inventory ssh web01 db01 -o fleet --merge runs
- THEN fleet/web01 and fleet/db01 each contain cbom.cdx.json and report.md of that host's scan, fleet/_fleet contains the merged fleet CBOM of both hosts, and fleet/ssh-run.json lists both hosts as collected

#### Scenario: No password prompt
- GIVEN a host that only accepts password authentication
- WHEN the runner scans it
- THEN no prompt appears, that host is reported as failed with the ssh error, and the other hosts are still scanned

#### Scenario: Option injection into ssh
- WHEN a destination starts with "-" (for example -oProxyCommand=...) or contains whitespace
- THEN the run stops with a usage error before any host is contacted and exit code 2

#### Scenario: Output directory option rejected
- WHEN pqc-inventory ssh web01 -- -o /tmp/x runs
- THEN the run stops with a usage error and exit code 2

### Requirement: Nothing installed or left on the target
The runner SHALL deliver the tool to each target on the SSH connection itself, run the scan from a private temporary directory created with mode 0700, and remove that directory when the remote command ends, also when the scan fails or the connection is closed. It SHALL NOT install packages, change configuration or write anywhere else on the target.

#### Scenario: Temporary directory removed
- WHEN a scan over SSH completes, or fails because the scan exits with an error
- THEN no pqcinv.* directory remains in the target's temporary directory

#### Scenario: Without root
- GIVEN the operator logs in as an unprivileged user and does not pass --sudo
- WHEN the runner scans the host
- THEN the scan runs as that user and its report notes the areas not visible without root

#### Scenario: Missing Python on the target
- GIVEN a target without a Python >= 3.8 interpreter
- WHEN the runner scans it
- THEN that host is reported as failed with a message naming the missing interpreter and the other hosts are unaffected

### Requirement: Scan output from a target is untrusted
The runner SHALL treat the data returned by a target as untrusted: it SHALL accept only regular files and directories with relative names that stay inside the host's directory, enforce limits on total size and number of files, require a cbom.cdx.json, and place a host's result into `DIR/<host>/` only when it is complete. A violation SHALL fail that host without writing outside DIR.

#### Scenario: Hostile archive
- GIVEN a target that returns an archive containing a symbolic link, an absolute path or a path with ".."
- WHEN the runner receives it
- THEN that host is reported as failed, no file outside DIR is created or changed, and DIR/<host> does not exist

#### Scenario: Oversized output
- GIVEN a target that returns more data than --max-output-mb
- WHEN the runner receives it
- THEN the transfer is stopped and that host is reported as failed

### Requirement: Partial failures, resume and exit codes
A failing host SHALL NOT stop the other hosts. Re-running into the same DIR SHALL skip hosts that already have a result unless --rescan is given. The exit code SHALL be 0 when every host was collected and no P1 finding exists, 1 when every host was collected and at least one P1 finding exists (in a host scan or the merged fleet), 2 on a usage error, and 3 when at least one host failed.

#### Scenario: One host unreachable
- GIVEN web01 is reachable and db01 is not
- WHEN pqc-inventory ssh web01 db01 -o fleet --merge runs
- THEN fleet/web01 is collected, fleet/_fleet merges web01, ssh-run.json names the failure of db01 and the exit code is 3

#### Scenario: Resume after a failure
- GIVEN fleet/web01 already holds a scan from a previous run
- WHEN the same command runs again
- THEN web01 is not contacted and is listed as skipped, and only db01 is scanned

### Requirement: Installer release lookup
When install.sh cannot determine the newest syft or gitleaks release through the GitHub API, it SHALL try the release redirect of github.com, and if that fails too, skip the tool with a message that names the version variable to pin it; an unsupported architecture SHALL be reported as such.

#### Scenario: API rate limit
- GIVEN the GitHub API answers 403 to the version lookup
- WHEN install.sh runs with external tools
- THEN the version is taken from the releases/latest redirect, or the tool is skipped with a message naming SYFT_VERSION or GITLEAKS_VERSION, and installation continues
