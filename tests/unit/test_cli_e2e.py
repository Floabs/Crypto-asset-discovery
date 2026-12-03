"""End-to-end: run the CLI on a fixture directory and check every output contract."""
import csv
import json
import os
import subprocess
import sys

import pytest

from conftest import ROOT, need


@need("openssl")
def test_cli_outputs(tmp_path):
    d = tmp_path / "srv"
    d.mkdir()
    subprocess.run(["openssl", "genrsa", "-out", str(d / "weak.key"), "1024"], check=True, capture_output=True)
    os.chmod(str(d / "weak.key"), 0o644)
    (d / ".env").write_text("GITHUB_TOKEN=ghp_" + "a1B2c3D4e5" * 4 + "\n")
    out = tmp_path / "out"
    r = subprocess.run([sys.executable, "-m", "pqcinv", "-o", str(out), "-m", "keys,secrets,configs",
                        "--key-paths", str(d), "--secret-paths", str(d), "--no-probe"],
                       cwd=ROOT, capture_output=True, text=True, timeout=600)
    assert r.returncode == 2, r.stdout + r.stderr          # P1: world-readable private key

    for f in ("cbom.cdx.json", "report.md", "findings.csv", "summary.json", "commands.log"):
        assert (out / f).is_file(), f
    bom = json.loads((out / "cbom.cdx.json").read_text())
    assert bom["specVersion"] == "1.6" and bom["components"]
    rows = list(csv.DictReader((out / "findings.csv").open(), delimiter=";"))
    assert rows[0]["priority"].startswith("P1")
    assert "Migrationsprioritaeten" in (out / "report.md").read_text()

    key = (d / "weak.key").read_text().splitlines()[1]
    token = "a1B2c3D4e5" * 4
    for p in out.rglob("*"):
        if p.is_file():
            t = p.read_text(errors="replace")
            assert key not in t and token not in t, "secret material leaked into %s" % p


@need("openssl")
def test_cbom_validates_against_cyclonedx_schema(tmp_path):
    v = pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion
    d = tmp_path / "srv"
    d.mkdir()
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(d / "k.pem"),
                    "-out", str(d / "c.pem"), "-days", "30", "-subj", "/CN=x"], check=True, capture_output=True)
    out = tmp_path / "out"
    subprocess.run([sys.executable, "-m", "pqcinv", "-o", str(out), "-m", "libs,keys,configs",
                    "--key-paths", str(d), "--no-probe"], cwd=ROOT, capture_output=True, timeout=600)
    err = v.JsonStrictValidator(SchemaVersion.V1_6).validate_str((out / "cbom.cdx.json").read_text())
    assert err is None, str(err)[:2000]
