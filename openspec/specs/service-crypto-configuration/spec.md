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
The scanner SHALL record TLS settings of the system OpenSSL configuration, nginx, Apache httpd, Postfix, Dovecot and HAProxy, resolving cipher-string macros to concrete suites.

#### Scenario: nginx groups
- GIVEN nginx with ssl_ecdh_curve X25519:prime256v1
- WHEN the configs module runs
- THEN the nginx TLS entry reports no PQ or hybrid key exchange

### Requirement: VPN configuration
The scanner SHALL record OpenVPN, WireGuard and strongSwan/IPsec crypto settings without copying key material, and SHALL treat a WireGuard PresharedKey as protection against harvest-now-decrypt-later.

#### Scenario: WireGuard with PSK
- GIVEN /etc/wireguard/wg0.conf with a PresharedKey
- WHEN the configs module runs
- THEN its key exchange status is hybrid and no key value appears in the output

### Requirement: Disk, password and auth crypto
The scanner SHALL record LUKS cipher and PBKDF per encrypted device, password-hash scheme counts from /etc/shadow (no hashes), Kerberos enctypes, Samba NTLM settings and the kernel module-signing hash.

#### Scenario: Shadow
- GIVEN three accounts with yescrypt hashes
- WHEN the configs module runs as root
- THEN the output states "yescrypt: 3" and contains no hash

### Requirement: Configuration reference index
The scanner SHALL index absolute paths of key material referenced by files under /etc together with the referencing file and service.

#### Scenario: Index
- WHEN /etc/postfix/main.cf references /etc/ssl/private/mail.key
- THEN that path maps to Postfix
