## Why

The service scanner covers SSH, web servers, VPNs and a thin slice of mail and Kerberos. The services that
hold the most long-lived data on a typical server are missing: databases (PostgreSQL, MySQL/MariaDB), DNS
zone signing (DNSSEC) and Kubernetes control planes. Their TLS key exchange decides harvest-now-decrypt-later
exposure of database traffic and cluster secrets, and their at-rest / signing choices (password hashing,
DNSSEC algorithms, etcd secret encryption) are part of every PQC migration plan (NSA CNSA 2.0 inventory step,
see `docs/pqc-vertrauenslage.md`). The existing Postfix entry only reads non-default values (`postconf -n`),
so a default Postfix reports no key exchange at all, and Kerberos ignores the KDC and keytabs.

## What Changes

- New scanner module `pqcinv/scanners/services.py`, run as part of the `configs` module:
  - **PostgreSQL**: `postgresql.conf` (+ `include`/`include_dir`) and `pg_hba.conf` on every supported
    distribution layout; TLS on/off, listen addresses, `ssl_groups`/`ssl_ecdh_curve` (with the version
    default when unset), `ssl_ciphers`, minimum protocol, `password_encryption`, hba auth methods.
  - **MySQL / MariaDB**: `my.cnf` trees (+ `!include`/`!includedir`), server sections only; `tls_kex`,
    `ssl_cipher`, `tls_ciphersuites`, `tls_version`, `require_secure_transport`, `force_pqc`, default
    authentication plugin.
  - **DNSSEC**: BIND (`dnssec-policy` algorithms, `dnssec-validation`, `K*.key` public key files, never
    `.private`), Knot DNS policies, Unbound validation + root trust anchor algorithm, systemd-resolved `DNSSEC=`.
  - **Kubernetes**: kubeadm static pod manifests (kube-apiserver, etcd), kubelet config, k3s/RKE2 config;
    TLS minimum version and cipher suites, Go default key exchange derived from the Kubernetes version
    (Go >= 1.24 in Kubernetes >= 1.33 offers X25519MLKEM768), `GODEBUG` opt-outs, and the etcd
    secret-encryption providers of the `EncryptionConfiguration` (key material never read into output).
  - **Kerberos**: KDC `kdc.conf` (`supported_enctypes`, `master_key_type`), keytab enctypes via `klist -k -e`
    (never `-K`), PKINIT hint.
- `configs.py`: Postfix reads effective values (`postconf <names>` incl. defaults) and falls back to parsing
  `main.cf` when `postconf` is missing; protocol/cipher/security-level details; service names for the new services.
- `classify.py`: recognise `SCRAM-SHA-256`, `mysql_native_password` (SHA-1, broken), `caching_sha2_password`,
  `secretbox` (XSalsa20-Poly1305), DNSSEC algorithm mnemonics incl. `DSA-NSEC3-SHA1`.
- All new scanners take a filesystem `root` argument (default `/`) so tests run on fixture trees; this is
  also the hook later used by 0008-container-image-scan.

## Capabilities

### Modified Capabilities
- `service-crypto-configuration`: database, DNSSEC and Kubernetes requirements; Postfix effective config;
  KDC and keytab enctypes.
- `quantum-risk-classification`: names for the new password-auth, DNSSEC and secretbox identifiers.

## Impact

- Code: `pqcinv/scanners/services.py` (new), `pqcinv/scanners/configs.py`, `pqcinv/classify.py`;
  tests `tests/unit/test_services.py`, `tests/unit/test_classify.py`; distro fixtures in `tests/distro/`.
- Distributions: all. Paths for Debian, RHEL/Fedora, SUSE, Arch and Alpine layouts are searched; no tool is
  distribution-specific.
- Invariants:
  (1) read-only: only reads regular files and runs `postconf`, `postconf -n`, `klist -k -e`, `openssl ciphers`,
  `kubelet --version`, `k3s --version`, `rke2 --version`; none change state.
  (2) no secrets: DNSSEC `.private` files are never opened, `klist` is never called with `-K`, the
  Kubernetes `EncryptionConfiguration` is parsed in memory and never copied to `raw/`; only provider names
  and key lengths are reported. A unit test asserts the fixture key never appears in any output file.
  (3) offline/deterministic: Kubernetes key exchange is derived from a fixed version table in code.
  (4) every tool is optional; without it the file parsers still run, or a note is recorded.
  (5) output stays valid: only existing asset kinds (`protocol`, `config`) and fields are used; no
  `output.py` change.
  (6) distribution-neutral: per-capability path lists cover all supported families.

## Out of scope

- Querying running databases (per-user auth plugins, `pg_authid`): needs credentials and a connection.
- STARTTLS handshake probing of PostgreSQL/MySQL ports (runtime-crypto-probing slice if needed).
- Kubernetes Secrets, ServiceAccount keys and cluster API access; CNI/service-mesh (Istio, Cilium) TLS.
- Dovecot, Exim, OpenLDAP, Redis, MongoDB (candidates for a follow-up change).
- Scanning an unpacked image root from the CLI (`--root`, change 0008).
