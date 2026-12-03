## ADDED Requirements

### Requirement: Scan several hosts over SSH
`pqc-inventory ssh HOST...` SHALL run the unchanged read-only scan on every named host through the operator's OpenSSH client in batch mode and SHALL collect each host's complete scan output into `DIR/<host>/`, the layout `pqc-inventory merge DIR` reads. It SHALL never prompt for, ask for or store a credential. Options after `--` SHALL be passed to every scan, except an output directory.

#### Scenario: Two hosts collected and merged
- GIVEN two hosts reachable with the operator's SSH key and Python >= 3.8 on both
- WHEN pqc-inventory ssh web01 db01 -o fleet --merge runs
- THEN fleet/web01 and fleet/db01 each contain cbom.cdx.json and report.md of that host's scan, fleet/_fleet contains the merged fleet CBOM of both hosts, and fleet/ssh-run.json lists both hosts as collected

#### Scenario: No password prompt
- GIVEN a host that only accepts password authentication
- WHEN the runner scans it
- THEN no prompt appears, that host is reported as failed with the ssh error, and the other hosts are still scanned

#### Scenario: Option injection into ssh
- WHEN a destination starts with "-" (for example -oProxyCommand=...) or contains whitespace
- THEN the run stops with a usage error before any host is contacted and exit code 2

#### Scenario: Output directory option rejected
- WHEN pqc-inventory ssh web01 -- -o /tmp/x runs
- THEN the run stops with a usage error and exit code 2

### Requirement: Nothing installed or left on the target
The runner SHALL deliver the tool to each target on the SSH connection itself, run the scan from a private temporary directory created with mode 0700, and remove that directory when the remote command ends, also when the scan fails or the connection is closed. It SHALL NOT install packages, change configuration or write anywhere else on the target.

#### Scenario: Temporary directory removed
- WHEN a scan over SSH completes, or fails because the scan exits with an error
- THEN no pqcinv.* directory remains in the target's temporary directory

#### Scenario: Without root
- GIVEN the operator logs in as an unprivileged user and does not pass --sudo
- WHEN the runner scans the host
- THEN the scan runs as that user and its report notes the areas not visible without root

#### Scenario: Missing Python on the target
- GIVEN a target without a Python >= 3.8 interpreter
- WHEN the runner scans it
- THEN that host is reported as failed with a message naming the missing interpreter and the other hosts are unaffected

### Requirement: Scan output from a target is untrusted
The runner SHALL treat the data returned by a target as untrusted: it SHALL accept only regular files and directories with relative names that stay inside the host's directory, enforce limits on total size and number of files, require a cbom.cdx.json, and place a host's result into `DIR/<host>/` only when it is complete. A violation SHALL fail that host without writing outside DIR.

#### Scenario: Hostile archive
- GIVEN a target that returns an archive containing a symbolic link, an absolute path or a path with ".."
- WHEN the runner receives it
- THEN that host is reported as failed, no file outside DIR is created or changed, and DIR/<host> does not exist

#### Scenario: Oversized output
- GIVEN a target that returns more data than --max-output-mb
- WHEN the runner receives it
- THEN the transfer is stopped and that host is reported as failed

### Requirement: Partial failures, resume and exit codes
A failing host SHALL NOT stop the other hosts. Re-running into the same DIR SHALL skip hosts that already have a result unless --rescan is given. The exit code SHALL be 0 when every host was collected and no P1 finding exists, 1 when every host was collected and at least one P1 finding exists (in a host scan or the merged fleet), 2 on a usage error, and 3 when at least one host failed.

#### Scenario: One host unreachable
- GIVEN web01 is reachable and db01 is not
- WHEN pqc-inventory ssh web01 db01 -o fleet --merge runs
- THEN fleet/web01 is collected, fleet/_fleet merges web01, ssh-run.json names the failure of db01 and the exit code is 3

#### Scenario: Resume after a failure
- GIVEN fleet/web01 already holds a scan from a previous run
- WHEN the same command runs again
- THEN web01 is not contacted and is listed as skipped, and only db01 is scanned
