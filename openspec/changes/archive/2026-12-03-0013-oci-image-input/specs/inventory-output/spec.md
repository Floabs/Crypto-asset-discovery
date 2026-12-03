## MODIFIED Requirements

### Requirement: Exit codes
The tool SHALL exit with 2 when any P1 finding exists, with 3 when an `--image` input cannot be scanned (no inventory is written), and 0 otherwise.

#### Scenario: P1
- GIVEN a world-readable private key
- WHEN the scan ends
- THEN the exit code is 2

#### Scenario: Image input not scannable
- GIVEN an image archive with a tampered layer
- WHEN pqc-inventory --image runs
- THEN the exit code is 3 and no output directory is created

### Requirement: Host platform metadata
The CBOM's metadata component SHALL record the OS id, the distribution family, the package database and the scan target (`pqcinv:scan-target` = `host` for the running host, `rootfs` for an unpacked image or root filesystem, `image` for an image archive or OCI layout) as properties. The host path of a scanned root SHALL NOT be written to the CBOM.

#### Scenario: Alpine host
- WHEN a scan runs on Alpine
- THEN the metadata component has properties os:family=alpine and os:package-db=apk

#### Scenario: Image scan target
- WHEN pqc-inventory --root /tmp/img runs
- THEN the metadata component has property pqcinv:scan-target=rootfs, no property or path contains /tmp/img, and the report names an offline image scan

## ADDED Requirements

### Requirement: Image provenance metadata
For an image archive or OCI layout the CBOM's metadata component SHALL record the image reference (`pqcinv:image-ref`), the image digest (`pqcinv:image-digest`: the manifest digest for an OCI layout, the image ID = config digest for a legacy Docker archive) and the platform (`pqcinv:image-platform`) when known, and the report SHALL name the image instead of a directory.

#### Scenario: Image archive provenance
- WHEN pqc-inventory --image app.tar runs for the image app:1.4 with manifest digest sha256:abc...
- THEN the metadata component has pqcinv:scan-target=image, pqcinv:image-ref=app:1.4, pqcinv:image-digest=sha256:abc... and pqcinv:image-platform, the report names the image, and no output file contains the temporary unpack directory
