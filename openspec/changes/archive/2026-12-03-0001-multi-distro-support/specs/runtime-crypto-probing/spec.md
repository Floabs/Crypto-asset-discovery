## ADDED Requirements

### Requirement: Discover listening sockets without ss
When ss is not installed the scanner SHALL read listening TCP sockets from /proc/net/tcp and /proc/net/tcp6 and record that it did so in commands.log.

#### Scenario: Minimal container
- GIVEN a host without ss and a service listening on 127.0.0.1:2222
- WHEN the runtime module runs
- THEN port 2222 is probed like on a host with ss
