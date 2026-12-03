## Why

Since 0010 `pqc-inventory merge` turns finished scans of many hosts into one fleet CBOM and report. Getting those
scans is still manual: install the tool on every host, run it, copy the output directory back, keep the names apart.
For a fleet of dozens of machines that is the step operators skip. The maintainer planned the collection step as a
separate change after 0010 (ROADMAP 0016): run the unchanged read-only scan on many hosts over SSH, with the
operator's own SSH setup, and lay the outputs out the way `merge` already reads them.

## What Changes

- New subcommand `pqc-inventory ssh HOST [HOST ...] [--hosts FILE] [-o DIR] [-j N] [--sudo] [--python PY]
  [--timeout S] [--rescan] [--merge] [--lang de|en] [-- SCAN-OPTIONS...]`, dispatched from `cli.py` next to `diff`
  and `merge`.
- Uses the system OpenSSH client with the operator's own `~/.ssh/config`, agent and `known_hosts`, always in
  `BatchMode` (never prompts, never stores or asks for a password; host key checking is left to the operator's
  configuration).
- **Nothing is installed on the target.** The running pqc-inventory package is sent as an in-memory zip application
  on the SSH channel's stdin; a POSIX `sh` script on the target writes it into a private `mktemp -d` directory
  (umask 077), runs the scan (`python3 -I`, optionally under `sudo -n`), streams the output directory back as a tar
  stream on stdout and removes the directory on exit, also when the scan fails.
- **Layout `DIR/<host>/`** = one complete scan output directory per host, so `pqc-inventory merge DIR` reads it
  directly; `--merge` does that at the end into `DIR/_fleet/`. The run is recorded in `DIR/ssh-run.json` (per host:
  destination, status, exit code, duration, error).
- **The returned tar stream is untrusted input**: only regular files and directories with plain relative names are
  extracted, size and file count are capped, a host is only accepted with a `cbom.cdx.json`, and it lands in
  `DIR/<host>/` atomically (extract into a hidden partial directory, then rename).
- Re-running into the same DIR skips hosts that already have a result (finish a partial run); `--rescan` replaces them.
- Exit codes: 0 all hosts collected and no P1 finding, 1 all collected and a P1 finding on at least one host (or in
  the merged fleet), 2 usage error, 3 at least one host failed (the others are still collected and merged).

## Capabilities

### Modified Capabilities
- `host-platform-support`: remote scan of several hosts over SSH (transport, nothing left on the target, output
  layout, untrusted results, partial failure, exit codes).

## Impact

- Code: new `pqcinv/sshrun.py`; `pqcinv/cli.py` gets two dispatch lines; UI texts in `pqcinv/i18n.py`.
  Unit tests `tests/unit/test_sshrun.py` use a fake `ssh` program that runs the remote command locally, so the whole
  pipeline (zip application, remote script, tar stream, extraction, merge) runs without network or root.
  Distro E2E: every distribution container starts `sshd` on loopback and runs `pqc-inventory ssh` against itself
  (root and unprivileged login), then merges and validates the fleet CBOM. README section.
- Distributions: all. Target hosts need `sh`, `mktemp`, `tar` and Python >= 3.8, all present after `install.sh`'s
  prerequisites on every supported family; the operator's host needs the OpenSSH client.
- Invariants:
  1. *Read-only*: on the target only the private temporary directory is written and it is removed by a trap on exit,
     HUP, INT and TERM. Nothing is installed and no configuration changes. Locally only DIR is written.
  2. *No secret material*: only the scan output travels, which holds none. The runner never sees or stores
     credentials: authentication is the operator's SSH agent/keys, BatchMode rules out password prompts.
  3. *Deterministic and offline*: the scan itself is unchanged and stays offline on each host. The `ssh` subcommand is
     an explicit orchestration step (like `install.sh`) that only contacts the hosts the operator names, with the
     operator's SSH client. `openspec/project.md` invariant 3 is reworded to say so.
  4. *Zero hard dependencies*: standard library only; `ssh` is an external tool of the operator's host (missing ->
     clear error, exit 2), the target needs nothing beyond what the scan needs.
  5. *Explainable*: each host keeps its own `commands.log`; `ssh-run.json` records the exact ssh command line and
     the result of every host.
  6. *Distribution-neutral*: the target script is POSIX `sh` and works with GNU and BusyBox tools; tested on every family.

## Out of scope

- Other transports (WinRM, Ansible, Salt, agents) and non-Linux targets.
- Password authentication, storing credentials, `sudo` with a password prompt (`sudo -n` only), jump-host options of
  our own (use `ProxyJump` in the SSH configuration).
- Installing optional tools (syft, gitleaks) on targets: coverage on a target is what that host has installed.
- Scheduling, inventory files of other tools, and host discovery.
