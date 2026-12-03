## Context

`configs.py` already holds SSH, TLS services, VPN, disk and auth scanners and is 380 lines long. The new
services are file-driven (configuration on disk) and mostly need no external tool. Change 0008 will add
scanning of an unpacked root filesystem.

## Decisions

### D1 - New module `scanners/services.py`, called from `scan_configs`
Keeps `configs.py` readable and gives the new parsers one place. The CLI module list is unchanged
(`-m configs` covers them), so no `cli.py` change (owned by 0005 in parallel). Reversible: functions can
move later without behaviour change.

### D2 - Every new scanner takes `root="/"`
All paths are built with `os.path.join(root, ...)` and reported as host paths (`/etc/...`). Unit tests run
on fixture trees under `tmp_path` instead of monkeypatching `open`. 0008 can pass its `--root` through.
Commands (`postconf`, `klist`, `kubelet`) only run when `root == "/"`, because they would describe the
running host, not the fixture/image.

### D3 - Unset TLS groups: use documented defaults only where they are fixed by the service
- PostgreSQL < 18: `ssl_ecdh_curve` default `prime256v1` (single curve, no hybrid possible).
  PostgreSQL >= 18: `ssl_groups` default `X25519:prime256v1` (postgresqlco.nf/doc/en/param/ssl_groups).
  Version from `PG_VERSION` in the data directory or the Debian `/etc/postgresql/<ver>/` path.
- MySQL `tls_kex` empty and MariaDB (no groups variable) use the OpenSSL defaults; with OpenSSL >= 3.5 they
  offer X25519MLKEM768 (dev.mysql.com post-quantum-cryptography-ssl, mariadb.com PQC in MariaDB TLS). The
  scanner does not guess: key exchange stays empty, a flag says "OpenSSL default - see OpenSSL system policy
  / verify with a handshake".
- Kubernetes sets no `CurvePreferences`, so Go's default applies: Go 1.24 (Kubernetes >= 1.33) offers
  X25519MLKEM768, Go 1.23 (Kubernetes 1.32) X25519Kyber768Draft00, older only classical curves
  (kubernetes.dev/blog/2025/07/18/pqc-in-k8s). `GODEBUG=tlsmlkem=0` / `tlskyber=0` in a manifest removes
  the hybrid. The derivation is marked `kex_source` in `extra`. Unknown version -> key exchange empty + note.

Trade-off: a version table needs maintenance when Go changes defaults; it is the only offline option
(invariant 3) and is covered by unit tests.

### D4 - Severity of "no encryption"
TLS switched off (PostgreSQL `ssl=off`, MySQL `ssl=0`/`skip_ssl`) on a non-loopback listener, MD5 password
storage and `password` (cleartext) on `host` lines (which also accept non-TLS connections) are reported with
status `broken` so they become P1/P2 through the existing prioritisation; `password` on `hostssl`/`local` is
`legacy`. An `md5` hba method with SCRAM-stored passwords authenticates with SCRAM (PostgreSQL behaviour), so
it is not broken but flagged. An unset MySQL/MariaDB default plugin is a hint (status `unknown`), because the
effective plugin is stored per user in the database. Loopback-only listeners without TLS are recorded with status `unknown` and a flag.
Kubernetes `identity` as first (write) provider means Secrets are stored unencrypted in etcd: status
`unknown` with a flag (not a broken *algorithm*, and P1 would overstate it next to exposed RSA-1024).

### D5 - Secret material
- DNSSEC: only `K<zone>+<alg>+<tag>.key` (public DNSKEY) files are read; `.private` never.
- Kerberos keytabs: `klist -k -e` (enctype names); `-K` (key bytes) is never used.
- Kubernetes `EncryptionConfiguration`: read in memory; output contains provider type, name and key length
  (from base64 length), never the key. The file is not saved to `raw/`.
- Every configuration copied to `raw/` passes `redact()`: password/secret/token/PSK/key-data assignments, TSIG
  `secret "..."`, URL userinfo (`mysql://u:pw@`), Kubernetes `name: *PASSWORD*` + `value:`, YAML block scalars
  after a secret key, Postfix `static:user:pass`.
- `hba_file` can be set by the (non-root) database owner on RHEL/Arch layouts; it is parsed but copied to
  `raw/` only when named `pg_hba*`, so it cannot be used to exfiltrate `/etc/shadow` into the scan output.
- Files are opened non-blocking and must be regular files up to 2 MiB (FIFOs or `/dev/zero` behind a `K*.key`
  name in a group-writable key directory cannot hang the root scan or exhaust memory).

### D6 - Minimal YAML without dependencies
Manifests and kubelet/k3s configs are parsed line-wise for the few keys needed (`- --flag=value`,
`key: value`, provider list items). No PyYAML (invariant 4). Unknown layouts degrade to "not found".

## Fallbacks for external tools

| Tool | Used for | Missing |
|---|---|---|
| `postconf` | effective Postfix values incl. defaults | parse `/etc/postfix/main.cf` (explicit values only) + note |
| `openssl ciphers` | resolve cipher-string macros | raw cipher list is reported |
| `klist` | keytab enctypes | keytab listed without enctypes; note on the live host |
| `kubelet --version` | Kubernetes version when no manifest image tag | key exchange not derived + note |

## Risks

- Tree mode (`root != "/"`, used by unit tests and later by 0008): absolute symlinks inside the tree (Debian
  `/etc/mysql/my.cnf -> /etc/alternatives/my.cnf`) and absolute include paths are resolved against the
  scanning host, not re-rooted. The CLI has no `--root` yet, so live scans are unaffected; 0008 must re-root
  symlink targets before it exposes tree scans.

- Config dialects vary (quoting, includes). Parsers accept the documented syntax and ignore what they do not
  understand; each scanner runs inside the existing per-subscan exception guard.
