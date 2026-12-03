# Tasks

## 1. Runner core

- [x] 1.1 `pqcinv/sshrun.py`: argument parsing, destination checks, labels, `--hosts` file, scan option validation, ssh command line - unit tests in `tests/unit/test_sshrun.py`
- [x] 1.2 In-memory zip application of the running package and remote POSIX sh script (temp dir, trap cleanup, sudo, python check, tar stream, exit codes) - unit tests with a fake `ssh` that runs the command locally
- [x] 1.3 Receiving and safe extraction of the tar stream (size and member caps, regular files/directories only, no links or `..`, atomic rename), resume/`--rescan` - unit tests with hostile archives

## 2. Orchestration and output

- [x] 2.1 Parallel workers, per-host timeout, Ctrl-C cleanup, `ssh-run.json`, console lines, exit codes 0/1/2/3, `--merge` into `DIR/_fleet` - unit tests (failure of one host, P1, merge)
- [x] 2.2 `pqc-inventory ssh` dispatched from `cli.py`, UI texts in `pqcinv/i18n.py` (de/en) - i18n coverage test
- [ ] 2.3 Distro E2E: sshd on loopback in every container, `pqc-inventory ssh` as root and as unprivileged user, `--merge`, nothing left in the target's temp dir, merged CBOM validated (`tests/distro/in-container.sh`, `run.sh`)
- [x] 2.4 README section "Mehrere Hosts per SSH scannen"; `openspec/project.md` invariant 3 wording

## 3. Roadmap

- [ ] 3.1 Update the ROADMAP.md row of 0016 (status + evidence)
