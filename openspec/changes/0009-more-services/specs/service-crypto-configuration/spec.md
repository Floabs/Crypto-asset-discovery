## MODIFIED Requirements

### Requirement: TLS service configuration
The scanner SHALL record TLS settings of the system OpenSSL configuration, nginx, Apache httpd, Postfix, Dovecot and HAProxy, resolving cipher-string macros to concrete suites. For Postfix it SHALL use effective values including defaults (postconf with explicit parameter names) and SHALL fall back to parsing main.cf when postconf is not installed.

#### Scenario: nginx groups
- GIVEN nginx with ssl_ecdh_curve X25519:prime256v1
- WHEN the configs module runs
- THEN the nginx TLS entry reports no PQ or hybrid key exchange

#### Scenario: Postfix defaults
- GIVEN Postfix whose main.cf does not set tls_eecdh_auto_curves
- WHEN the configs module runs with postconf available
- THEN the Postfix TLS entry lists the effective default curves as its key exchange

#### Scenario: Postfix without postconf
- GIVEN /etc/postfix/main.cf with smtpd_tls_mandatory_protocols = !SSLv2, !SSLv3 and no postconf binary
- WHEN the configs module runs
- THEN a Postfix TLS entry is still recorded from main.cf and a note says that defaults could not be resolved

### Requirement: Disk, password and auth crypto
The scanner SHALL record LUKS cipher and PBKDF per encrypted device, password-hash scheme counts from /etc/shadow (no hashes), Kerberos enctypes of the client configuration, the KDC configuration (supported_enctypes, master_key_type) and of keytabs (enctype names only, never key bytes), Samba NTLM settings and the kernel module-signing hash.

#### Scenario: Shadow
- GIVEN three accounts with yescrypt hashes
- WHEN the configs module runs as root
- THEN the output states "yescrypt: 3" and contains no hash

#### Scenario: KDC with RC4
- GIVEN kdc.conf with supported_enctypes = aes256-cts-hmac-sha1-96:normal arcfour-hmac:normal
- WHEN the configs module runs
- THEN the Kerberos KDC entry has status broken and names RC4

#### Scenario: Keytab
- GIVEN a keytab readable by the scanner and klist installed
- WHEN the configs module runs
- THEN the keytab entry lists its enctypes and klist was not called with -K

## ADDED Requirements

### Requirement: Database TLS configuration
The scanner SHALL record the TLS configuration of PostgreSQL (postgresql.conf with includes) and MySQL/MariaDB (my.cnf with !include/!includedir, server sections only) for the Debian, RHEL/Fedora, SUSE, Arch and Alpine file layouts. Unset key-exchange groups SHALL take the default of the detected PostgreSQL version; otherwise the key exchange stays empty with a note that the OpenSSL default applies. TLS disabled on a non-loopback listener SHALL be reported as broken.

#### Scenario: PostgreSQL 16 default curve
- GIVEN /etc/postgresql/16/main/postgresql.conf with ssl = on and no ssl_ecdh_curve
- WHEN the configs module runs
- THEN the PostgreSQL TLS entry lists prime256v1 as key exchange and flags missing PQ/hybrid key exchange

#### Scenario: PostgreSQL 18 hybrid groups
- GIVEN PostgreSQL 18 with ssl_groups = 'X25519MLKEM768:X25519'
- WHEN the configs module runs
- THEN the PostgreSQL TLS entry has key-exchange status hybrid

### Requirement: Database password authentication
The scanner SHALL record password_encryption and the pg_hba.conf authentication methods of PostgreSQL and the default authentication plugin of MySQL/MariaDB; MD5, cleartext and mysql_native_password authentication SHALL be reported as broken. Password lines SHALL be removed before configuration files are copied to raw output.

#### Scenario: md5 in pg_hba
- GIVEN a pg_hba.conf host line with method md5
- WHEN the configs module runs
- THEN the PostgreSQL authentication entry has status broken and names MD5

#### Scenario: MySQL PQC groups
- GIVEN [mysqld] tls_kex = X25519MLKEM768:secp256r1
- WHEN the configs module runs
- THEN the MySQL TLS entry has key-exchange status hybrid

#### Scenario: MariaDB native password
- GIVEN [mariadb] default_authentication_plugin = mysql_native_password
- WHEN the configs module runs
- THEN the authentication entry has status broken

#### Scenario: Client password not copied
- GIVEN my.cnf with a [client] password line
- WHEN the configs module runs
- THEN the password value appears in no output file

### Requirement: DNSSEC configuration
The scanner SHALL record DNSSEC signing algorithms of BIND (dnssec-policy and K*.key public DNSKEY files) and Knot DNS policies, and the validation state of BIND, Unbound (including the algorithm of the configured trust anchor) and systemd-resolved. It SHALL never open DNSSEC .private key files. A configured trust anchor SHALL be treated as a trust anchor for prioritisation.

#### Scenario: BIND ECDSA zone key
- GIVEN /var/lib/bind/Kexample.com.+013+12345.key containing a DNSKEY with flags 257
- WHEN the configs module runs
- THEN a DNSSEC entry for zone example.com, role KSK, algorithm ECDSA-P256 with status vulnerable is recorded and the matching .private file was not read

#### Scenario: RSASHA1 policy
- GIVEN a BIND dnssec-policy with algorithm rsasha1
- WHEN the configs module runs
- THEN the DNSSEC policy entry has status broken

#### Scenario: Unbound root trust anchor
- GIVEN Unbound with auto-trust-anchor-file pointing to a root.key with a DS record of algorithm 8
- WHEN the configs module runs
- THEN the validation entry names RSA and is prioritised as a trust anchor (P4)

### Requirement: Kubernetes TLS configuration
The scanner SHALL record TLS settings of kube-apiserver, etcd and kubelet from kubeadm static pod manifests, the kubelet configuration and k3s/RKE2 configuration, and SHALL derive the default key exchange from the Kubernetes version (>= 1.33: X25519MLKEM768 hybrid; 1.32: X25519Kyber768Draft00 hybrid; older: classical) unless a GODEBUG setting disables the hybrid.

#### Scenario: Kubernetes 1.33 apiserver
- GIVEN /etc/kubernetes/manifests/kube-apiserver.yaml with image registry.k8s.io/kube-apiserver:v1.33.2
- WHEN the configs module runs
- THEN the kube-apiserver TLS entry has key-exchange status hybrid and states that the key exchange was derived from the version

#### Scenario: GODEBUG opt-out
- GIVEN the same manifest with env GODEBUG value tlsmlkem=0
- WHEN the configs module runs
- THEN the kube-apiserver TLS entry flags missing PQ/hybrid key exchange

### Requirement: Kubernetes secret encryption
The scanner SHALL record the etcd secret-encryption providers of the kube-apiserver EncryptionConfiguration by type and key length and SHALL never copy key values into any output.

#### Scenario: Secrets encryption
- GIVEN an EncryptionConfiguration whose first provider for secrets is aescbc with a 32-byte key
- WHEN the configs module runs
- THEN an entry names AES-256-CBC for etcd secrets and the key value appears in no output file

#### Scenario: Unencrypted secrets
- GIVEN kube-apiserver without --encryption-provider-config
- WHEN the configs module runs
- THEN an entry flags that Secrets are stored unencrypted in etcd
