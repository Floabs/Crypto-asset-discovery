# service-crypto-configuration Specification

## Purpose

Captures the effective cryptographic configuration of services and system components, especially which key exchanges they offer, because those decide exposure to harvest-now-decrypt-later attacks.

## Requirements

### Requirement: Effective SSH configuration
The scanner SHALL record key exchange, host key, cipher and MAC algorithms of the SSH server (effective via sshd -T when possible, else parsed sshd_config including Include) and of the SSH client (ssh -G).

#### Scenario: sshd defaults
- GIVEN OpenSSH 9.6 with default configuration
- WHEN the configs module runs
- THEN the sshd entry lists sntrup761x25519-sha512 first and marks its key exchange as PQ-hybrid

### Requirement: TLS service configuration
The scanner SHALL record TLS settings of the system OpenSSL configuration, nginx, Apache httpd, Postfix and HAProxy, resolving cipher-string macros to concrete suites and ignoring comments. Dovecot is covered by the requirement "Mail service configuration". For Postfix it SHALL use effective values including defaults (postconf with explicit parameter names) and SHALL fall back to parsing main.cf when postconf is not installed.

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

#### Scenario: Directive named in a comment
- GIVEN an nginx configuration with the line "# Read up on ssl_ciphers to ensure a secure configuration."
- WHEN the configs module runs
- THEN the nginx TLS entry has no cipher list from that line

### Requirement: VPN configuration
The scanner SHALL record OpenVPN, WireGuard and strongSwan/IPsec crypto settings without copying key material, and SHALL treat a WireGuard PresharedKey as protection against harvest-now-decrypt-later.

#### Scenario: WireGuard with PSK
- GIVEN /etc/wireguard/wg0.conf with a PresharedKey
- WHEN the configs module runs
- THEN its key exchange status is hybrid and no key value appears in the output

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

### Requirement: Configuration reference index
The scanner SHALL index absolute paths of key material referenced by files under /etc together with the referencing file and service.

#### Scenario: Index
- WHEN /etc/postfix/main.cf references /etc/ssl/private/mail.key
- THEN that path maps to Postfix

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

#### Scenario: MySQL PQC groups
- GIVEN [mysqld] tls_kex = X25519MLKEM768:secp256r1
- WHEN the configs module runs
- THEN the MySQL TLS entry has key-exchange status hybrid

### Requirement: Database password authentication
The scanner SHALL record password_encryption and the pg_hba.conf authentication methods of PostgreSQL and the configured default authentication plugin of MySQL/MariaDB. MD5 password storage, mysql_native_password and cleartext passwords on connections that may be unencrypted (pg_hba host) SHALL be reported as broken; cleartext passwords restricted to TLS (hostssl) or the local socket SHALL be reported as legacy. Secret values SHALL be removed before configuration files are copied to raw output.

#### Scenario: md5 in pg_hba
- GIVEN password_encryption = md5 and a pg_hba.conf host line with method md5
- WHEN the configs module runs
- THEN the PostgreSQL authentication entry has status broken and names MD5

#### Scenario: md5 method with SCRAM passwords
- GIVEN PostgreSQL 16 with the default password_encryption and a pg_hba.conf line with method md5
- WHEN the configs module runs
- THEN the authentication entry is not broken and a flag recommends switching the method to scram-sha-256

#### Scenario: Cleartext password without TLS
- GIVEN a pg_hba.conf host line with method password
- WHEN the configs module runs
- THEN the PostgreSQL authentication entry has status broken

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
- THEN a DNSSEC entry for zone example.com, role KSK, algorithm ECDSAP256SHA256 (classified as ECDSA-P256) with status vulnerable is recorded and the matching .private file was not read

#### Scenario: RSASHA1 policy
- GIVEN a BIND dnssec-policy with algorithm rsasha1
- WHEN the configs module runs
- THEN the DNSSEC policy entry has status broken

#### Scenario: Unbound root trust anchor
- GIVEN Unbound with auto-trust-anchor-file pointing to a root.key with a DS record of algorithm 8
- WHEN the configs module runs
- THEN the validation entry names RSA and is prioritised as a trust anchor (P4)

### Requirement: Kubernetes TLS configuration
The scanner SHALL record TLS settings of kube-apiserver, etcd and kubelet from kubeadm static pod manifests, the kubelet configuration and k3s/RKE2 configuration. For kube-apiserver, kubelet and k3s/RKE2 it SHALL derive the default key exchange from the Kubernetes version (>= 1.33: X25519MLKEM768 hybrid; 1.32: X25519Kyber768Draft00 hybrid; older: classical) unless a GODEBUG setting disables the hybrid.

#### Scenario: Kubernetes 1.33 apiserver
- GIVEN /etc/kubernetes/manifests/kube-apiserver.yaml with image registry.k8s.io/kube-apiserver:v1.33.2
- WHEN the configs module runs
- THEN the kube-apiserver TLS entry has key-exchange status hybrid and states that the key exchange was derived from the version

#### Scenario: etcd key exchange not derived
- GIVEN /etc/kubernetes/manifests/etcd.yaml with image registry.k8s.io/etcd:3.5.16-0
- WHEN the configs module runs
- THEN the etcd TLS entry has no derived key exchange and a flag asks for a handshake check, because etcd uses its own Go version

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

### Requirement: Safe reading of service configuration
The service scanners SHALL read only regular files up to 2 MiB (no FIFOs, device or socket files, also behind symlinks), SHALL never open DNSSEC .private files, and SHALL copy a PostgreSQL hba_file to raw output only when its file name starts with pg_hba.

#### Scenario: FIFO named like a key file
- GIVEN /var/lib/bind/Kx.example.+013+11111.key is a FIFO
- WHEN the configs module runs
- THEN the scan continues without blocking

#### Scenario: hba_file redirected
- GIVEN postgresql.conf with hba_file = '/etc/shadow'
- WHEN the configs module runs
- THEN no content of /etc/shadow appears in any output file

### Requirement: Configuration files when no daemon can be queried
When the effective configuration cannot be queried from a running daemon (image mode), the scanner SHALL read the configuration files of OpenSSH (sshd_config with Include, ssh_config), the OpenSSL system configuration, nginx, Apache httpd, Dovecot, HAProxy, Postfix and the services of 0009 from the scanned tree, report the explicitly configured values without expanding cipher-string macros with the host's OpenSSL, and note that built-in defaults were not resolved.

#### Scenario: sshd in an image
- GIVEN an image whose /etc/ssh/sshd_config sets KexAlgorithms curve25519-sha256 and includes sshd_config.d/*.conf
- WHEN the image is scanned
- THEN the OpenSSH server entry lists curve25519-sha256 and flags missing PQ key exchange, and sshd was not executed

#### Scenario: nginx in an image
- GIVEN an image whose /etc/nginx/conf.d/tls.conf sets ssl_ecdh_curve X25519MLKEM768:X25519
- WHEN the image is scanned
- THEN an nginx TLS entry with a hybrid key exchange is recorded without running nginx

### Requirement: Mail service configuration
The scanner SHALL record the TLS and authentication configuration of Dovecot (2.3 and 2.4 names, includes, doveconf -n when live) and Exim (config.autogenerated, exim4.conf or exim.conf with macros and conditionals evaluated, exim -bP when live), applying and naming documented defaults. Dovecot *.conf.ext files SHALL only be searched for the password scheme and never copied.

#### Scenario: Dovecot hybrid curve list from an include
- GIVEN dovecot.conf with !include conf.d/*.conf and conf.d/10-ssl.conf setting ssl_curve_list = X25519MLKEM768:X25519
- WHEN the configs module runs
- THEN the Dovecot TLS entry has key-exchange status hybrid

#### Scenario: Dovecot without TLS on the network
- GIVEN dovecot.conf with ssl = no, disable_plaintext_auth = no and the default listen address
- WHEN the configs module runs
- THEN the Dovecot TLS entry and the Dovecot authentication entry have status broken

#### Scenario: Exim Debian macros
- GIVEN config.autogenerated defining MAIN_TLS_ENABLE and setting tls_advertise_hosts and tls_certificate inside .ifdef MAIN_TLS_ENABLE
- WHEN the configs module runs
- THEN the Exim TLS entry reports STARTTLS as offered with tls_advertise_hosts = *

### Requirement: Mail service weaknesses
TLS disabled on a mail listener beyond loopback, and cleartext SASL (PLAIN, LOGIN) offered there without a TLS requirement, SHALL be reported as broken. CRAM-MD5 and DIGEST-MD5 SHALL be reported as broken.

#### Scenario: Exim AUTH PLAIN without TLS condition
- GIVEN an Exim plaintext authenticator with public_name PLAIN and no server_advertise_condition on $tls_in_cipher
- WHEN the configs module runs
- THEN the Exim SMTP AUTH entry has status broken

### Requirement: Directory service configuration
The scanner SHALL record the TLS configuration and password storage of OpenLDAP slapd from cn=config (slapd.d LDIF) or slapd.conf, with the default password-hash {SSHA} when none is configured. For rootpw/olcRootPW only the scheme prefix SHALL be evaluated (no prefix = cleartext). The LDIF tree SHALL not be copied to raw output and rootpw SHALL be removed from a copied slapd.conf.

#### Scenario: Default password hash
- GIVEN a slapd.d tree without olcPasswordHash and olcRootPW:: holding a base64-encoded {SSHA} value
- WHEN the configs module runs
- THEN the OpenLDAP password storage entry has status broken, names {SSHA}, and the rootpw value appears in no output

### Requirement: LDAP client configuration
The scanner SHALL record the TLS settings of the client ldap.conf when it sets more than TLS_CACERT. TLS_REQCERT never or allow SHALL be reported as broken.

#### Scenario: Client without certificate verification
- GIVEN /etc/ldap/ldap.conf with TLS_REQCERT never
- WHEN the configs module runs
- THEN the OpenLDAP client entry has status broken

#### Scenario: Package default client configuration
- GIVEN an ldap.conf that only sets TLS_CACERT
- WHEN the configs module runs
- THEN no OpenLDAP client entry is recorded

### Requirement: Key-value and document store configuration
The scanner SHALL record the TLS and authentication configuration of Redis and Valkey (with include) and MongoDB (YAML, including legacy net.ssl keys). TLS disabled on a listener beyond loopback SHALL be reported as broken. Redis passwords, ACL passwords and ACL hashes SHALL be removed before configuration files are copied to raw output.

#### Scenario: Redis on all interfaces without TLS
- GIVEN redis.conf with bind 0.0.0.0, port 6379 and requirepass set
- WHEN the configs module runs
- THEN the Redis TLS entry has status broken and the requirepass value appears in no output

#### Scenario: Packaged Redis default
- GIVEN redis.conf with bind 127.0.0.1 -::1 and no tls-port
- WHEN the configs module runs
- THEN the Redis TLS entry is not broken and flags TLS disabled for local connections only

### Requirement: MongoDB authentication
The scanner SHALL report the MongoDB authentication mechanisms (default SCRAM-SHA-1 and SCRAM-SHA-256) and SHALL report a missing security.authorization on a listener beyond loopback as broken. A pre-2.6 INI configuration SHALL be noted and not evaluated.

#### Scenario: MongoDB default mechanisms
- GIVEN mongod.conf with net.tls.mode requireTLS and no setParameter.authenticationMechanisms
- WHEN the configs module runs
- THEN the MongoDB authentication entry lists SCRAM-SHA-1 and SCRAM-SHA-256 and has status legacy
