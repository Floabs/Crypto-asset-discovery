# Tasks

## 1. Classification

- [ ] 1.1 Recognise SCRAM-SHA-256, mysql_native_password, caching_sha2_password, secretbox, DSA-NSEC3-SHA1 - unit tests in `tests/unit/test_classify.py`

## 2. Services scanner

- [ ] 2.1 `services.py` skeleton with `root` handling, safe file reading, raw saving with password redaction
- [ ] 2.2 PostgreSQL (conf + includes, hba, version defaults) - unit tests
- [ ] 2.3 MySQL/MariaDB (my.cnf tree, server sections, tls_kex, auth plugin) - unit tests
- [ ] 2.4 DNSSEC (BIND, Knot, Unbound, systemd-resolved; no `.private`) - unit tests
- [ ] 2.5 Kubernetes (manifests, kubelet, k3s/RKE2, Go default KEX, EncryptionConfiguration without key leak) - unit tests
- [ ] 2.6 Kerberos KDC + keytabs (`klist -k -e`, never `-K`) - unit tests

## 3. Existing scanners

- [ ] 3.1 Postfix effective values + `main.cf` fallback; service names for new services - unit tests
- [ ] 3.2 Wire `services` into `scan_configs`

## 4. End-to-end

- [ ] 4.1 CLI run on a fixture root produces a schema-valid CBOM with the new findings and no secret material
- [ ] 4.2 Distro E2E: service config fixtures in `tests/distro/in-container.sh`, assertions in `check_scan.py`
- [ ] 4.3 Independent review gates (correctness, security, spec compliance) and real-scan smoke test

## 5. Docs and roadmap

- [ ] 5.1 README: covered services
- [ ] 5.2 Update the ROADMAP.md row of 0009 (status + evidence)
