# runtime-crypto-probing Specification

## Purpose

Observes cryptography in use right now: what listening services actually negotiate, and which running processes have crypto libraries loaded.

## Requirements

### Requirement: Probe listening services on loopback only
For each listening TCP port the scanner SHALL attempt handshakes against the host itself only: first STARTTLS when the port is a STARTTLS candidate, otherwise (or when the candidate does not speak the protocol) an SSH and then a TLS handshake. It SHALL record offered and negotiated key exchange, host key or signature, suite and certificate.

#### Scenario: TLS service
- GIVEN nginx serves TLS on 0.0.0.0:8443
- WHEN the runtime module runs
- THEN a TLS service entry for port 8443 records the negotiated group and the certificate is inventoried

#### Scenario: Address bound but not local
- GIVEN a listener bound with IP_FREEBIND to 192.0.2.77:2525, an address not assigned to the host
- WHEN the runtime module runs
- THEN no connection is opened to 192.0.2.77 and a note lists the skipped port

#### Scenario: STARTTLS port first
- GIVEN Postfix listening on port 25
- WHEN the runtime module runs
- THEN the STARTTLS probe runs and no SSH handshake is attempted on port 25

### Requirement: Test PQ-hybrid acceptance
When the local OpenSSL supports X25519MLKEM768 the scanner SHALL test whether each TLS service accepts it; otherwise it SHALL state that the test was not possible.

#### Scenario: Old OpenSSL
- GIVEN OpenSSL 3.0
- WHEN a TLS service is probed
- THEN the entry notes that PQ-hybrid support could not be tested

### Requirement: Disable probing
With --no-probe the scanner SHALL open no network connection.

#### Scenario: No probe
- WHEN the tool runs with --no-probe
- THEN no handshake is attempted and the report notes it

### Requirement: Processes using crypto libraries
The scanner SHALL map running processes to the crypto libraries they have loaded and flag processes still using a deleted (replaced) library file.

#### Scenario: Stale library
- GIVEN sshd still maps a deleted libcrypto.so.3 after an update
- WHEN the runtime module runs
- THEN the report advises restarting sshd

### Requirement: Discover listening sockets without ss
When ss is not installed the scanner SHALL read listening TCP sockets from /proc/net/tcp and /proc/net/tcp6 and record that it did so in commands.log.

#### Scenario: Minimal container
- GIVEN a host without ss and a service listening on 127.0.0.1:2222
- WHEN the runtime module runs
- THEN port 2222 is probed like on a host with ss

### Requirement: STARTTLS services on loopback
For a candidate port the scanner SHALL first run a plaintext negotiation against the host itself that proves the protocol (SMTP, IMAP, POP3, LDAP, PostgreSQL, MySQL) and reads whether the TLS upgrade is offered, sending no credentials and no state-changing command and bounding every reply. When the upgrade is offered it SHALL perform the TLS handshake after STARTTLS and record the same fields as for a direct TLS service, including the certificate and the PQ-hybrid acceptance test.

#### Scenario: Postfix with STARTTLS
- GIVEN Postfix listening on 0.0.0.0:25 and offering STARTTLS
- WHEN the runtime module runs
- THEN an SMTP service entry for port 25 records the negotiated TLS version, suite and group with source Live-Handshake and the server certificate is inventoried

### Requirement: STARTTLS candidate ports
A port SHALL be a STARTTLS candidate when it is well known for one of the protocols or its listening process is a known server of them; implicit-TLS ports (465, 636, 993, 995) SHALL NOT be candidates. A recognised STARTTLS port SHALL NOT also be probed with SSH; a candidate that does not speak the protocol SHALL be probed with SSH and TLS as before.

#### Scenario: Port that is not the expected protocol
- GIVEN a web server listening on port 25
- WHEN the runtime module runs
- THEN no STARTTLS entry is recorded and the port is probed with the SSH and TLS handshakes

#### Scenario: Client-first protocol guarded
- GIVEN an SSH server listening on port 5432
- WHEN the runtime module runs
- THEN no SSLRequest is sent to it and it is not reported as PostgreSQL

### Requirement: Service without STARTTLS
When a recognised service completes its capability exchange without offering the TLS upgrade, the scanner SHALL record a protocol finding that states that connections and credentials are unencrypted.

#### Scenario: LDAP without TLS
- GIVEN slapd on 0.0.0.0:389 answering the StartTLS extended request with protocolError
- WHEN the runtime module runs
- THEN an LDAP service entry for port 389 states that no STARTTLS is offered

#### Scenario: STARTTLS offered but handshake fails
- GIVEN a service that offers STARTTLS but whose TLS handshake fails with openssl and with the Python fallback
- WHEN the runtime module runs
- THEN its entry states that STARTTLS was offered and the TLS handshake failed

#### Scenario: Busy server
- GIVEN an IMAP server greeting with "* BYE" or an SMTP server answering EHLO with 421
- WHEN the runtime module runs
- THEN no "no STARTTLS" entry is recorded for it

### Requirement: Plaintext login before STARTTLS
When an SMTP, IMAP or POP3 service offers a password login (AUTH PLAIN/LOGIN, IMAP without LOGINDISABLED, POP3 USER or SASL PLAIN/LOGIN) before the upgrade, the scanner SHALL flag it on the service entry.

#### Scenario: Dovecot IMAP
- GIVEN Dovecot advertising STARTTLS and AUTH=PLAIN without LOGINDISABLED on port 143
- WHEN the runtime module runs
- THEN the IMAP service entry is flagged that a plaintext login is offered before STARTTLS

### Requirement: STARTTLS handshake without openssl
When openssl is not installed or cannot complete the STARTTLS handshake, the scanner SHALL perform the handshake with the Python standard library after the plaintext upgrade, record version, suite and certificate, and state that the PQ-hybrid test was not possible.

#### Scenario: Minimal host
- GIVEN a host without openssl and an SMTP server offering STARTTLS on loopback
- WHEN the runtime module runs
- THEN the SMTP service entry records the TLS version and suite and notes that PQ-hybrid support could not be tested

### Requirement: Key exchange from the handshake summary
The scanner SHALL record the named curve when the TLS summary reports an ECDH temporary key with a curve name, and the size when it reports a finite-field DH key.

#### Scenario: NIST curve
- GIVEN a TLS service whose handshake summary says "Server Temp Key: ECDH, prime256v1, 256 bits"
- WHEN the service is probed
- THEN its key exchange is prime256v1 (EC-P256), not the generic ECDH
