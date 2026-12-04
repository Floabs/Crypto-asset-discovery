"""Change 0017: findings of the documented user path (README, install.sh) in a fresh container."""
import csv
import json
import os
import shutil
import subprocess
import sys

from conftest import ROOT, need

from pqcinv.rootfs import OUTPUT_MARKER, RootFS, is_scan_output, mark_output


def _scan(out, paths, *extra, env=None):
    return subprocess.run([sys.executable, "-m", "pqcinv", "-o", str(out), "-m", "keys,secrets",
                           "--key-paths", str(paths), "--secret-paths", str(paths), "--no-probe",
                           "--secrets-tool", "builtin"] + list(extra),
                          cwd=ROOT, capture_output=True, text=True, timeout=600, env=env)


def _paths(out):
    return [r["path"] for r in csv.DictReader((out / "findings.csv").open(), delimiter=";")]


@need("openssl")
def test_second_scan_does_not_report_the_first_scans_output(tmp_path):
    # README: `sudo ./install.sh --run` writes the scan into the clone, i.e. below /home or /root, which the
    # next scan walks: the old CBOM ("password" texts) and raw/ copies came back as P2 plaintext secrets
    home = tmp_path / "home"
    home.mkdir()
    subprocess.run(["openssl", "genrsa", "-out", str(home / "svc.key"), "2048"], check=True, capture_output=True)
    (home / "app.conf").write_text("password = hunter2-correct-horse\n")
    first = home / "pqc-inventory-host-1"
    assert _scan(first, home).returncode in (0, 2)
    assert (first / OUTPUT_MARKER).is_file()
    # an output written before the marker existed (cbom.cdx.json + summary.json) is recognised as well
    legacy = home / "old-scan"
    shutil.copytree(str(first), str(legacy))
    os.unlink(str(legacy / OUTPUT_MARKER))

    second = tmp_path / "second"
    assert _scan(second, home).returncode in (0, 2)
    p1, p2 = _paths(first), _paths(second)
    assert sorted(p2) == sorted(p1), (p1, p2)
    assert not [p for p in p2 if "/pqc-inventory-host-1/" in p or "/old-scan/" in p]
    s1 = json.loads((first / "summary.json").read_text())
    s2 = json.loads((second / "summary.json").read_text())
    assert s1["assets"] == s2["assets"]
    report = (second / "report.md").read_text()
    assert "Fruehere pqc-inventory-Ausgaben nicht gescannt (2)" in report
    assert str(first) in report and str(legacy) in report


def test_walk_skips_marked_and_legacy_outputs_live_and_image(tmp_path):
    root = tmp_path / "root"
    for d in ("srv/a", "srv/out/raw", "srv/legacy/raw", "srv/b"):
        (root / d).mkdir(parents=True)
    mark_output(str(root / "srv" / "out"))
    (root / "srv" / "out" / "raw" / "x.pem").write_text("x")
    (root / "srv" / "legacy" / "cbom.cdx.json").write_text("{}")
    (root / "srv" / "legacy" / "summary.json").write_text("{}")
    (root / "srv" / "legacy" / "raw" / "y.pem").write_text("y")
    (root / "srv" / "a" / "k.pem").write_text("k")

    live = RootFS("/")
    seen = [dp for dp, _, _ in live.walk(str(root / "srv"))]
    assert str(root / "srv" / "a") in seen and str(root / "srv" / "b") in seen
    assert not [d for d in seen if "/out" in d or "/legacy" in d]
    assert live.skipped_outputs == {str(root / "srv" / "out"), str(root / "srv" / "legacy")}

    img = RootFS(str(root))
    seen = [dp for dp, _, _ in img.walk("/srv")]
    assert "/srv/a" in seen and not [d for d in seen if d.startswith(("/srv/out", "/srv/legacy"))]
    assert img.skipped_outputs == {"/srv/out", "/srv/legacy"}

    # a single cbom.cdx.json (e.g. an SBOM of an application) is not a scan output
    assert not is_scan_output(["cbom.cdx.json", "app.py"])


def test_in_scan_output_for_results_of_external_tools(tmp_path):
    own = tmp_path / "own"
    old = tmp_path / "data" / "old"
    (old / "raw" / "configs").mkdir(parents=True)
    own.mkdir()
    mark_output(str(old))
    fs = RootFS("/", exclude=(str(own),))
    assert fs.in_scan_output(str(old / "raw" / "configs" / "openssl.cnf"))
    assert fs.in_scan_output(str(own / "raw" / "f"))             # this scan's own output: dropped ...
    assert fs.skipped_outputs == {str(old)}                       # ... but not listed as an earlier output
    assert not fs.in_scan_output(str(tmp_path / "data" / "app.env"))


def test_merge_output_is_recognised_without_marker(tmp_path):
    # merge keeps its exact file set (cbom.cdx.json, report.md, summary.json): recognised as a legacy output
    scan = tmp_path / "scan"
    assert _scan(scan, tmp_path / "nothing").returncode == 0
    m = tmp_path / "m"
    subprocess.run([sys.executable, "-m", "pqcinv", "merge", str(scan), "-o", str(m)],
                   cwd=ROOT, capture_output=True, timeout=120)
    assert sorted(os.listdir(str(m))) == ["cbom.cdx.json", "report.md", "summary.json"]
    assert is_scan_output(os.listdir(str(m)))


def test_missing_tools_are_named_in_the_report(tmp_path):
    # README "Ohne Installation": python3 -m pqcinv on a minimal system silently reported less
    empty = tmp_path / "bin"
    empty.mkdir()
    out = tmp_path / "out"
    r = _scan(out, tmp_path / "nothing", env=dict(os.environ, PATH=str(empty)))
    assert r.returncode == 0, r.stdout + r.stderr
    report = (out / "report.md").read_text()
    assert "Werkzeuge nicht installiert, weniger Ergebnisse: openssl, ssh-keygen, gpg, readelf, ssh, ss, gnutls-cli" \
        in report
    r = _scan(tmp_path / "en", tmp_path / "nothing", "--lang", "en", env=dict(os.environ, PATH=str(empty)))
    assert "Tools not installed, fewer results: openssl" in (tmp_path / "en" / "report.md").read_text()


@need("openssl")
def test_priority_examples_list_each_place_once(tmp_path):
    # a bundle with several certificates is one place: the examples showed the same path three times
    d = tmp_path / "pki"
    d.mkdir()
    pems = []
    for i in range(4):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(d / ("k%d" % i)),
                        "-out", str(d / ("c%d.pem" % i)), "-days", "30", "-subj", "/CN=e2e-%d" % i],
                       check=True, capture_output=True)
        pems.append((d / ("c%d.pem" % i)).read_text())
        os.unlink(str(d / ("k%d" % i)))
        os.unlink(str(d / ("c%d.pem" % i)))
    (d / "bundle.pem").write_text("".join(pems))
    out = tmp_path / "out"
    assert _scan(out, d).returncode in (0, 2)
    rows = [ln for ln in (out / "report.md").read_text().splitlines() if "bundle.pem" in ln and "| certificate |" in ln]
    assert rows, (out / "report.md").read_text()[:3000]
    for ln in rows:
        assert ln.count("bundle.pem") == 1, ln
        assert "| 4 |" in ln, ln
