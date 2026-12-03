# runtime-crypto-probing Specification

## Purpose

Observes cryptography in use right now: what listening services actually negotiate, and which running processes have crypto libraries loaded.

## Requirements

### Requirement: Probe listening services on loopback only
For each listening TCP port the scanner SHALL attempt an SSH and then a TLS handshake against the host itself only, and record offered and negotiated key exchange, host key or signature, suite and certificate.

#### Scenario: TLS service
- GIVEN nginx serves TLS on 0.0.0.0:8443
- WHEN the runtime module runs
- THEN a TLS service entry for port 8443 records the negotiated group and the certificate is inventoried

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
