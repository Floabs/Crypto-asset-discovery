## MODIFIED Requirements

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
