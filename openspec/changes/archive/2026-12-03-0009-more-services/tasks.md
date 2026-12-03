# Tasks

## 1. Classification

- [x] 1.1 Recognise SCRAM-SHA-256, mysql_native_password, caching_sha2_password, secretbox, DSA-NSEC3-SHA1 - unit tests in `tests/unit/test_classify.py`

## 2. Services scanner

- [x] 2.1 `services.py` skeleton with `root` handling, safe file reading, raw saving with password redaction
- [x] 2.2 PostgreSQL (conf + includes, hba, version defaults) - unit tests
- [x] 2.3 MySQL/MariaDB (my.cnf tree, server sections, tls_kex, auth plugin) - unit tests
- [x] 2.4 DNSSEC (BIND, Knot, Unbound, systemd-resolved; no `.private`) - unit tests
- [x] 2.5 Kubernetes (manifests, kubelet, k3s/RKE2, Go default KEX, EncryptionConfiguration without key leak) - unit tests
- [x] 2.6 Kerberos KDC + keytabs (`klist -k -e`, never `-K`) - unit tests

## 3. Existing scanners

- [x] 3.1 Postfix effective values + `main.cf` fallback; service names for new services - unit tests
- [x] 3.2 Wire `services` into `scan_configs`

## 4. End-to-end

- [x] 4.1 `scan_services` on a fixture root produces a schema-valid CBOM with the new findings and no secret material (CLI `--root` arrives with 0008); real `python3 -m pqcinv -m configs` scan with PostgreSQL 16, MariaDB, BIND, Unbound, Postfix and MIT Kerberos installed
- [x] 4.2 Distro E2E: service config fixtures in `tests/distro/in-container.sh`, assertions in `check_scan.py`
- [x] 4.3 Independent review gates (correctness, security, spec compliance) and real-scan smoke test - 26 findings, all real ones fixed with regression tests; tree-mode symlink re-rooting handed to 0008 (design.md Risks)

## 5. Docs and roadmap

- [x] 5.1 README: covered services
- [x] 5.2 Update the ROADMAP.md row of 0009 (status + evidence)
