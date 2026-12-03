## ADDED Requirements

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
