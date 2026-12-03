## Context

`pqc-inventory merge` (0010, `pqcinv/merge.py`) expands a directory into its immediate subdirectories that hold a
`cbom.cdx.json`, skips a subdirectory that holds its own earlier fleet output, and refuses an output directory equal
to that parent directory. The scan (`pqcinv/cli.py`) writes a self-contained output directory and exits 0, or 2 when
a P1 finding exists. `install.sh` installs the package under `/opt/pqc-inventory` and runs it with `python3 -I`.

## Decisions

1. **Transport = the operator's OpenSSH client.** `ssh -T -o BatchMode=yes -o ConnectTimeout=30
   -o ServerAliveInterval=30 -o ServerAliveCountMax=4 [-F FILE] -- DEST COMMAND`. Everything else (user, port,
   identity, `ProxyJump`, host key policy) comes from the operator's SSH configuration; the runner never sets
   `StrictHostKeyChecking`, never writes `known_hosts` and never handles a password. A destination starting with `-`
   or containing whitespace or control characters is a usage error (option injection into ssh). `--ssh PROG` selects
   the client program (tests use a fake one); a missing client is a usage error (exit 2), not a host failure.
2. **Tool delivery without installation.** The runner builds a zip application in memory from the `pqcinv` package it
   is running from (`*.py` files only, sorted, fixed timestamps, so the same version yields the same bytes and the
   SHA-256 in `ssh-run.json` identifies it). It is written to the ssh process's stdin. On the target the scan runs the
   same code as the operator's copy: no version skew between hosts, nothing left behind.
3. **Remote script (POSIX sh, GNU and BusyBox).**
   ```
   umask 077; d=$(mktemp -d "${TMPDIR:-/tmp}/pqcinv.XXXXXX") || exit 90
   trap 'rm -rf "$d"' EXIT; trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
   cat > "$d/pqcinv.pyz" || exit 91
   command -v PY >/dev/null 2>&1 || { echo "...python..." >&2; exit 92; }
   rc=0; PY -I "$d/pqcinv.pyz" -o "$d/out" SCANARGS </dev/null >"$d/scan.log" 2>&1 || rc=$?
   [ -f "$d/out/cbom.cdx.json" ] || { tail -n 20 "$d/scan.log" >&2; exit 93..; }
   tar -C "$d/out" -cf - . || exit 94
   exit $rc
   ```
   With `--sudo` the script runs under `sudo -n sh -c SCRIPT` (no prompt; a password requirement fails that host).
   Arguments are quoted with `shlex.quote`; ssh joins them into one string for the login shell. The script's exit
   status is the scan's (0 or 2 = success) unless a setup step failed (90-94, then the host fails with a message for
   that step); 255 is ssh's own connection error.
4. **Scan options after `--`** are passed to every remote scan. They are validated locally with the scan's own
   argument parser (so abbreviations like `--ou` are caught); `-o/--out` is rejected because the runner owns the
   output directory, `diff`/`merge` as first word are rejected, `--lang` defaults to the runner's `--lang`.
5. **Host labels and layout.** Label = destination without `user@`, characters outside `[A-Za-z0-9._-]` replaced by
   `_` (same rule as merge labels). A label must start with a letter or digit (no `.`/`..`, no hidden names), must not
   be `_fleet`, and must be unique within the run; violations are usage errors before anything connects.
   `--hosts FILE` reads one destination per line (`#` comments, blank lines ignored), in addition to the arguments.
   Output: `DIR/<label>/` (exactly the scan output), `DIR/ssh-run.json`, with `--merge` `DIR/_fleet/`. Default DIR
   `./pqc-inventory-ssh-<date>`.
6. **Receiving untrusted output.** The ssh stdout is streamed into `DIR/.<label>.tar.partial` and the transfer is
   aborted (ssh killed, host failed) beyond `--max-output-mb` (default 512). Extraction reads the archive with
   `tarfile` and writes every member itself, never with `extract`/`extractall`: only regular files and directories,
   names relative, normalised, without `..` and control characters, at most 10 000 members, the sum of member sizes
   within the same cap; files are created with `O_EXCL|O_NOFOLLOW` below a fresh `DIR/.<label>.partial/` directory, with the
   permissions of a local scan output (0666/0777 minus the umask), so CI and other users read collected scans like local ones.
   Any violation fails that host and removes the partial directory; nothing is written outside DIR. Without a
   `cbom.cdx.json` the host fails. Only then is the partial directory renamed to `DIR/<label>/` (atomic on the same
   file system). Stale partial entries of the hosts in this run are removed at start.
7. **Resume.** An existing `DIR/<label>/` with a `cbom.cdx.json` marks a host as done: it is skipped (status
   `skipped`) unless `--rescan`, which moves the old directory aside only after the new result is complete and then
   deletes it. Re-running the same command after a partial failure therefore only contacts the failed hosts.
8. **Parallelism and timeouts.** `-j N` (default 4) worker threads, one ssh process each. `--timeout S` (default 3600)
   per host covers connect, transfer and scan; on timeout the ssh process is killed, the remote side sees a hangup
   and its trap removes the temporary directory. Ctrl-C kills all ssh processes, removes partial results and exits 130.
9. **Run record and exit codes.** `ssh-run.json` (sorted by label): version, pyz SHA-256, the ssh command line per
   host (without the zip payload), status `ok`/`p1`/`skipped`/`failed`, exit code, seconds, error (last stderr lines,
   control characters removed, max 2 KB). Console: one line per host as it finishes, then a summary. Exit code:
   2 usage error; 3 any host failed; else 1 if any collected scan reported P1 (scan exit 2) or `--merge` returned 1;
   else 0. With `--merge` the merge runs over all hosts present in DIR (also skipped ones) when at least one exists,
   also after a host failure, and a merge input error makes the run exit 2.

## Fallbacks for external tools

- `ssh` missing on the operator's host: usage error with a message, exit 2 (no host is contacted).
- `python3` (or `--python`) missing or older than 3.8 on a target: that host fails with "python3 >= 3.8 not found";
  the scan's own startup check prints the version error into the returned stderr.
- `sudo` missing or asking for a password with `--sudo`: that host fails with sudo's message.
- `tar`/`mktemp` are part of coreutils/BusyBox on every supported family; if missing, that host fails with the step.

## Risks / Trade-offs

- A target killed hard (SIGKILL of the remote shell, power loss) can leave `/tmp/pqcinv.XXXXXX` behind; it holds the
  zip application and scan output (no secret material). Documented in the README.
- The remote login shell must accept POSIX quoting (`sh`, `bash`, `dash`, `zsh`, BusyBox `ash`); csh/fish login
  shells are not supported and fail that host.
- The scan runs with the target's installed tools; a host without openssl etc. has lower coverage, as in a local run.
