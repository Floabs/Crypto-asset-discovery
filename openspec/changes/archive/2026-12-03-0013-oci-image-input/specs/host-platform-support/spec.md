## ADDED Requirements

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
