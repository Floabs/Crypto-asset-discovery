"""pqc-inventory ssh: targets, scan options, zip application, remote script, untrusted tar stream, resume, exit codes
(change 0016). A fake ssh program runs the remote command locally with sh, so the whole pipeline runs without network
or root; tests/distro runs the same against a real sshd in every distribution container."""
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import zipfile

import pytest

from conftest import ROOT
from pqcinv import sshrun
from pqcinv.i18n import Translator

T = Translator("de")

FAKE_SSH = r"""#!/bin/sh
# fake ssh: skip options up to --, take the destination, run the rest like a login shell would
log=${FAKE_SSH_LOG:-/dev/null}
printf '%s\n' "$*" >> "$log"
while [ $# -gt 0 ]; do case "$1" in --) shift; break;; -o|-F) shift 2;; *) shift;; esac; done
dest=$1; shift
case "$dest" in
  *down*) cat >/dev/null; echo "ssh: connect to host $dest port 22: Connection refused" >&2; exit 255;;
  *slow*) cat >/dev/null; sleep 30; exit 0;;
  *evil*) cat >/dev/null; cat "$FAKE_SSH_TAR"; exit "${FAKE_SSH_RC:-0}";;
  *big*) cat >/dev/null; head -c 3000000 /dev/zero; exit 0;;
esac
exec sh -c "$*"
"""

FAKE_SUDO = r"""#!/bin/sh
[ "$1" = -n ] || { echo "fake sudo: -n missing" >&2; exit 1; }
shift
echo used > "$FAKE_SUDO_MARK"
exec "$@"
"""


def _exe(path, body):
    path.write_text(body)
    path.chmod(0o755)
    return str(path)


@pytest.fixture
def env(tmp_path, monkeypatch):
    """fake ssh + sudo, a private TMPDIR for the 'remote' side, a key directory with a world-readable RSA-1024 key."""
    b = tmp_path / "bin"
    b.mkdir()
    ssh = _exe(b / "fakessh", FAKE_SSH)
    _exe(b / "sudo", FAKE_SUDO)
    rtmp = tmp_path / "remote-tmp"
    rtmp.mkdir()
    keys = tmp_path / "keys"
    keys.mkdir()
    empty = tmp_path / "empty"
    empty.mkdir()
    subprocess.run(["openssl", "genrsa", "-out", str(keys / "weak.key"), "1024"], check=True, capture_output=True)
    os.chmod(str(keys / "weak.key"), 0o644)
    monkeypatch.setenv("PATH", str(b) + os.pathsep + os.environ.get("PATH", ""))
    monkeypatch.setenv("TMPDIR", str(rtmp))
    monkeypatch.setenv("FAKE_SSH_LOG", str(tmp_path / "ssh.log"))
    monkeypatch.setenv("FAKE_SUDO_MARK", str(tmp_path / "sudo-used"))
    return {"ssh": ssh, "rtmp": rtmp, "keys": str(keys), "empty": str(empty), "tmp": tmp_path,
            "out": str(tmp_path / "fleet")}


def run(env, hosts, *extra, scan=None, keys=None):
    argv = ["ssh", "--ssh", env["ssh"], "--python", sys.executable, "-o", env["out"]] + list(extra) + list(hosts)
    argv += ["--", "-m", "keys", "--key-paths", keys or env["keys"], "--no-probe"] + list(scan or [])
    r = subprocess.run([sys.executable, "-m", "pqcinv"] + argv, cwd=ROOT, capture_output=True, text=True, timeout=300)
    doc = None
    p = os.path.join(env["out"], sshrun.RUN_FILE)
    if os.path.isfile(p):
        with open(p, encoding="utf-8") as fh:
            doc = json.load(fh)
    return r, doc


def hosts_of(doc):
    return {h["label"]: h for h in doc["hosts"]}


# ------------------------------------------------------------------------------------------------ targets
def test_labels_and_destinations():
    assert sshrun.parse_target("web01", T) == ("web01", "web01")
    assert sshrun.parse_target("admin@db01.example.org", T) == ("db01.example.org", "admin@db01.example.org")
    assert sshrun.parse_target("ssh://root@10.0.0.5:2222", T) == ("10.0.0.5", "ssh://root@10.0.0.5:2222")
    assert sshrun.parse_target("v6=ssh://root@[fe80::1]:22", T) == ("v6", "ssh://root@[fe80::1]:22")
    assert sshrun.parse_target("db=admin@db01", T) == ("db", "admin@db01")


@pytest.mark.parametrize("spec", ["-oProxyCommand=touch /tmp/pwned", "web01 -v", "a\nb", "", "x=-oProxyCommand=id",
                                  "..", "root@.hidden", "_fleet", "user@", "::1"])
def test_bad_targets_are_usage_errors(spec):
    with pytest.raises(sshrun.UsageError):
        sshrun.parse_target(spec, T)


def test_duplicate_labels(tmp_path):
    ns = sshrun.build_parser(T).parse_args(["web01", "root@web01"])
    with pytest.raises(sshrun.UsageError):
        sshrun.targets(ns, T)
    f = tmp_path / "hosts"
    f.write_text("# fleet\nweb01\n\n  db01  \nweb01\n")
    ns = sshrun.build_parser(T).parse_args(["--hosts", str(f), "app=10.0.0.9"])
    assert sshrun.targets(ns, T) == [("app", "10.0.0.9"), ("db01", "db01"), ("web01", "web01")]


@pytest.mark.parametrize("bad", [["-o", "/tmp/x"], ["--ou", "/tmp/x"], ["--out=/tmp/x"], ["merge", "a"],
                                 ["--no-such-option"], ["--help"]])
def test_scan_options_rejected(bad):
    with pytest.raises(sshrun.UsageError):
        sshrun.scan_options(bad, "de", T)


def test_scan_options_lang():
    assert sshrun.scan_options(["-m", "keys"], "en", T) == ["--lang", "en", "-m", "keys"]
    assert sshrun.scan_options(["--lang", "de"], "en", T)[-1] == "de"


def test_ssh_command_batchmode_and_option_end():
    ns = sshrun.build_parser(T).parse_args(["--sudo", "-F", "/etc/cfg", "web01"])
    cmd = sshrun.ssh_command(ns, "web01", "echo hi")
    assert cmd[0] == "ssh" and "BatchMode=yes" in cmd and cmd[-3:] == ["--", "web01", "sudo -n sh -c 'echo hi'"]
    assert cmd[cmd.index("-F") + 1] == "/etc/cfg"
    assert not any("StrictHostKeyChecking" in c for c in cmd)     # host key policy stays the operator's


# ------------------------------------------------------------------------------------------------ zip application
def test_pyz_reproducible_and_runnable(tmp_path):
    a, b = sshrun.build_pyz(), sshrun.build_pyz()
    assert a == b
    names = zipfile.ZipFile(io.BytesIO(a)).namelist()
    assert names[0] == "__main__.py" and "pqcinv/cli.py" in names and "pqcinv/scanners/keys.py" in names
    assert not any("__pycache__" in n or not n.endswith(".py") for n in names)
    p = tmp_path / "x.pyz"
    p.write_bytes(a)
    r = subprocess.run([sys.executable, "-I", str(p), "--version"], capture_output=True, text=True, cwd=str(tmp_path))
    assert r.returncode == 0 and "pqc-inventory" in r.stdout


# ------------------------------------------------------------------------------------------------ end to end (fake ssh)
def test_fleet_collect_merge_and_partial_failure(env):
    r, doc = run(env, ["web01", "admin@db01", "down01"], "--merge")
    assert r.returncode == sshrun.EXIT_FAILED, r.stderr + r.stdout
    h = hosts_of(doc)
    assert h["web01"]["status"] == "p1" and h["db01"]["status"] == "p1" and h["db01"]["destination"] == "admin@db01"
    assert h["down01"]["status"] == "failed" and "Connection refused" in h["down01"]["error"]
    for lb in ("web01", "db01"):
        d = os.path.join(env["out"], lb)
        for n in ("cbom.cdx.json", "report.md", "summary.json", "commands.log", "findings.sarif"):
            assert os.path.isfile(os.path.join(d, n)), (lb, n)
    assert not os.path.exists(os.path.join(env["out"], "down01"))
    assert sorted(os.listdir(env["out"])) == ["_fleet", "db01", "ssh-run.json", "web01"]   # no partial leftovers
    s = json.load(open(os.path.join(env["out"], "_fleet", "summary.json"), encoding="utf-8"))
    assert s["fleet"]["hosts"] == 2 and s["fleet"]["by_priority"]["P1"] >= 1
    assert os.listdir(str(env["rtmp"])) == []          # nothing left in the target's temp directory
    assert h["web01"]["ssh_command"][-1] == "sh -c <remote_script>" and "BatchMode=yes" in h["web01"]["ssh_command"]
    assert len(doc["pyz_sha256"]) == 64 and "trap" in doc["remote_script"]
    # merge reads the layout directly, too
    m = subprocess.run([sys.executable, "-m", "pqcinv", "merge", env["out"], "-o", str(env["tmp"] / "m2")],
                       cwd=ROOT, capture_output=True, text=True)
    assert m.returncode == 1, m.stderr


def test_exit_codes_ok_and_p1(env):
    r, doc = run(env, ["web01"], keys=env["empty"])
    assert r.returncode == sshrun.EXIT_OK, r.stderr + r.stdout
    assert hosts_of(doc)["web01"]["status"] == "ok"
    r, doc = run(env, ["db01"])
    assert r.returncode == sshrun.EXIT_P1 and hosts_of(doc)["db01"]["status"] == "p1"


def test_resume_and_rescan(env):
    r, _ = run(env, ["web01"])
    assert r.returncode == sshrun.EXIT_P1
    first = os.stat(os.path.join(env["out"], "web01", "cbom.cdx.json")).st_mtime_ns
    open(os.path.join(env["tmp"], "ssh.log"), "w").close()
    r, doc = run(env, ["web01", "db01"])
    assert hosts_of(doc)["web01"]["status"] == "skipped" and hosts_of(doc)["db01"]["status"] == "p1"
    log = open(os.path.join(env["tmp"], "ssh.log")).read()
    assert " web01 " not in log and " db01 " in log                 # web01 was not contacted
    r, doc = run(env, ["web01"], "--rescan", keys=env["empty"])
    assert r.returncode == 0 and hosts_of(doc)["web01"]["status"] == "ok"
    assert os.stat(os.path.join(env["out"], "web01", "cbom.cdx.json")).st_mtime_ns != first
    assert not [n for n in os.listdir(env["out"]) if n.startswith(".")]


def test_existing_foreign_directory_is_not_replaced(env):
    d = os.path.join(env["out"], "web01")
    os.makedirs(d)
    open(os.path.join(d, "notes.txt"), "w").write("mine")
    r, doc = run(env, ["web01"])
    assert r.returncode == sshrun.EXIT_FAILED and "--rescan" in hosts_of(doc)["web01"]["error"]
    assert os.listdir(d) == ["notes.txt"]


def test_sudo_and_shell_quoting(env):
    marker = env["tmp"] / "pwned"
    r, doc = run(env, ["web01"], "--sudo", keys="%s,$(touch %s)" % (env["keys"], marker))
    assert r.returncode == sshrun.EXIT_P1, r.stderr + r.stdout
    assert (env["tmp"] / "sudo-used").exists()
    assert not marker.exists()                          # scan options reach the remote scan as data, never as code


def test_missing_python_and_timeout(env):
    r, doc = run(env, ["web01"], "--python", "/nonexistent/python3")
    assert r.returncode == sshrun.EXIT_FAILED and "Python >= 3.8" in hosts_of(doc)["web01"]["error"]
    assert os.listdir(str(env["rtmp"])) == []
    r, doc = run(env, ["slow01"], "--timeout", "1")
    assert r.returncode == sshrun.EXIT_FAILED and "Zeitlimit" in hosts_of(doc)["slow01"]["error"]
    assert hosts_of(doc)["slow01"]["seconds"] < 20


def test_oversized_output(env):
    r, doc = run(env, ["big01"], "--max-output-mb", "1")
    assert r.returncode == sshrun.EXIT_FAILED and "1 MB" in hosts_of(doc)["big01"]["error"]
    assert not os.path.exists(os.path.join(env["out"], "big01"))


def test_usage_errors(env):
    for hosts, extra in ((["-oProxyCommand=id"], []), ([], []), (["web01"], ["--jobs", "0"]),
                         (["web01"], ["--ssh", "/nonexistent/ssh"])):
        argv = [sys.executable, "-m", "pqcinv", "ssh", "-o", env["out"]] + extra + hosts
        r = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True)
        assert r.returncode == sshrun.EXIT_USAGE, (hosts, extra, r.stderr)
    r = subprocess.run([sys.executable, "-m", "pqcinv", "ssh", "--ssh", env["ssh"], "-o", env["out"], "web01", "--",
                        "-o", "/tmp/elsewhere"], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == sshrun.EXIT_USAGE and "-o/--out" in r.stderr
    assert not os.path.exists(os.path.join(env["tmp"], "ssh.log"))        # nothing was contacted


def test_english_console(env):
    r, _ = run(env, ["down01"], "--lang", "en")
    assert "SSH connection failed" in r.stdout and "Collected: 0" in r.stdout


# ------------------------------------------------------------------------------------------------ untrusted tar stream
def _tar(path, members):
    with tarfile.open(str(path), "w") as tf:
        for name, kind, data in members:
            ti = tarfile.TarInfo(name)
            if kind == "file":
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            elif kind == "dir":
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
            elif kind == "sym":
                ti.type, ti.linkname = tarfile.SYMTYPE, data
                tf.addfile(ti)
            elif kind == "hard":
                ti.type, ti.linkname = tarfile.LNKTYPE, data
                tf.addfile(ti)
            elif kind == "fifo":
                ti.type = tarfile.FIFOTYPE
                tf.addfile(ti)
    return str(path)


CB = ("./cbom.cdx.json", "file", b"{}")
HOSTILE = {
    "symlink": [CB, ("./report.md", "sym", "/etc/passwd")],
    "symlink-dir": [CB, ("./raw", "sym", "/tmp"), ("./raw/x", "file", b"x")],
    "hardlink": [CB, ("./h", "hard", "/etc/passwd")],
    "absolute": [CB, ("/tmp/pqcinv-abs-test", "file", b"x")],
    "dotdot": [CB, ("./../escaped.txt", "file", b"x")],
    "dotdot-deep": [CB, ("./raw/../../escaped.txt", "file", b"x")],
    "fifo": [CB, ("./p", "fifo", None)],
    "ctrl": [CB, ("./a\nb", "file", b"x")],
    "no-cbom": [("./report.md", "file", b"x")],
    "dup": [CB, CB],
}


@pytest.mark.parametrize("case", sorted(HOSTILE))
def test_extract_rejects_hostile_archives(tmp_path, case):
    t = _tar(tmp_path / "in.tar", HOSTILE[case])
    dest = tmp_path / "out" / ".h.partial"
    (tmp_path / "out").mkdir()
    with pytest.raises(sshrun.BadArchive):
        sshrun.extract(t, str(dest), 10 ** 6)
    assert not (tmp_path / "escaped.txt").exists() and not os.path.exists("/tmp/pqcinv-abs-test")
    assert not (tmp_path / "out" / "escaped.txt").exists()


def test_extract_limits_and_good_archive(tmp_path, monkeypatch):
    good = _tar(tmp_path / "good.tar", [("./", "dir", None), CB, ("./raw", "dir", None),
                                        ("./raw/sub/f.txt", "file", b"abc")])
    sshrun.extract(good, str(tmp_path / "g"), 10 ** 6)
    assert (tmp_path / "g" / "raw" / "sub" / "f.txt").read_bytes() == b"abc"
    um = os.umask(0)
    os.umask(um)
    assert stat.S_IMODE(os.stat(str(tmp_path / "g")).st_mode) == 0o777 & ~um          # like a local scan output
    assert stat.S_IMODE(os.stat(str(tmp_path / "g" / "raw" / "sub" / "f.txt")).st_mode) == 0o666 & ~um
    with pytest.raises(sshrun.BadArchive):
        sshrun.extract(_tar(tmp_path / "big.tar", [CB, ("./x", "file", b"y" * 2000)]), str(tmp_path / "b"), 1000)
    monkeypatch.setattr(sshrun, "MAX_MEMBERS", 3)
    many = [CB] + [("./f%d" % i, "file", b"") for i in range(5)]
    with pytest.raises(sshrun.BadArchive):
        sshrun.extract(_tar(tmp_path / "many.tar", many), str(tmp_path / "m"), 10 ** 6)
    with pytest.raises(sshrun.BadArchive):
        (tmp_path / "junk.tar").write_bytes(b"not a tar stream at all" * 100)
        sshrun.extract(str(tmp_path / "junk.tar"), str(tmp_path / "j"), 10 ** 6)


def test_hostile_target_end_to_end(env, monkeypatch):
    t = _tar(env["tmp"] / "evil.tar", [CB, ("./../../outside.txt", "file", b"pwned")])
    monkeypatch.setenv("FAKE_SSH_TAR", t)
    r, doc = run(env, ["evil01", "web01"], "--merge")
    h = hosts_of(doc)
    assert r.returncode == sshrun.EXIT_FAILED and h["evil01"]["status"] == "failed" and h["web01"]["status"] == "p1"
    assert "Ungueltige Ausgabe" in h["evil01"]["error"]
    assert not os.path.exists(os.path.join(env["out"], "evil01"))
    assert not (env["tmp"] / "outside.txt").exists() and not os.path.exists(os.path.join(env["out"], "..", "outside.txt"))
    assert os.path.isfile(os.path.join(env["out"], "_fleet", "cbom.cdx.json"))
    # exit code of the remote command other than 0/2 -> failed even with a well-formed archive
    monkeypatch.setenv("FAKE_SSH_TAR", _tar(env["tmp"] / "ok.tar", [CB]))
    monkeypatch.setenv("FAKE_SSH_RC", "1")
    r, doc = run(env, ["evil02"])
    assert hosts_of(doc)["evil02"]["status"] == "failed" and "Exit-Code 1" in hosts_of(doc)["evil02"]["error"]


def test_sigterm_stops_all_hosts(env):
    import signal
    import time
    p = subprocess.Popen([sys.executable, "-m", "pqcinv", "ssh", "--ssh", env["ssh"], "-o", env["out"], "-j", "2",
                          "slow1", "slow2", "web03"], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    time.sleep(2)
    t0 = time.time()
    p.send_signal(signal.SIGTERM)
    p.communicate(timeout=60)
    assert p.returncode == sshrun.EXIT_ABORT and time.time() - t0 < 20
    doc = json.load(open(os.path.join(env["out"], sshrun.RUN_FILE), encoding="utf-8"))
    assert {h["status"] for h in doc["hosts"]} == {"failed"}
    assert sorted(os.listdir(env["out"])) == [sshrun.RUN_FILE]
