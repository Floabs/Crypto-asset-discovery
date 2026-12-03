## MODIFIED Requirements

### Requirement: Host platform metadata
The CBOM's metadata component SHALL record the OS id, the distribution family, the package database and the scan target (`pqcinv:scan-target` = `host` for the running host, `rootfs` for an unpacked image or root filesystem) as properties. The host path of a scanned root SHALL NOT be written to the CBOM.

#### Scenario: Alpine host
- WHEN a scan runs on Alpine
- THEN the metadata component has properties os:family=alpine and os:package-db=apk

#### Scenario: Image scan target
- WHEN pqc-inventory --root /tmp/img runs
- THEN the metadata component has property pqcinv:scan-target=rootfs, no property or path contains /tmp/img, and the report names an offline image scan
