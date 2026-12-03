## ADDED Requirements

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
