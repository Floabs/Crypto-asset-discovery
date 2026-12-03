"""pqc-inventory diff: matching, classification, regression rule, outputs, exit codes (change 0006)."""
import copy
import json
import os
import re
import subprocess
import sys

import pytest

from conftest import ROOT, need
from pqcinv import diff

PRIO = {1: "P1 kritisch", 2: "P2 hoch", 3: "P3 mittel", 4: "P4 niedrig", 0: "OK"}


# ------------------------------------------------------------------------------------------------ CBOM builder
def finding(ref, name, path, status="vulnerable", prio=3, reason="", algos=(), **props):
    c = {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
         "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "other"}},
         "properties": [{"name": "pqc:status", "value": status}, {"name": "pqc:priority", "value": PRIO[prio]}]
         + ([{"name": "pqc:priority_reason", "value": reason}] if reason else [])
         + [{"name": k.replace("_", ":", 1), "value": v} for k, v in sorted(props.items())],
         "evidence": {"occurrences": [{"location": path}]}}
    c["_algos"] = list(algos)
    return c


def cert(ref, name, path, status="vulnerable", prio=3, not_after="2027-01-01T00:00:00Z", **kw):
    c = finding(ref, name, path, status, prio, **kw)
    c["cryptoProperties"] = {"assetType": "certificate", "certificateProperties": {"notValidAfter": not_after}}
    return c


def algo(name, status="vulnerable", basis="classical"):
    return {"type": "cryptographic-asset", "bom-ref": "algo:" + name, "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke"}},
            "properties": [{"name": "pqc:status", "value": status}, {"name": "pqc:math_basis", "value": basis}]}


def lib(name, version, capable="false", status="vulnerable"):
    return {"type": "library", "bom-ref": "lib:" + name.lower(), "name": name, "version": version,
            "properties": [{"name": "pqc:status", "value": status}, {"name": "pqc:pqc_capable", "value": capable}]}


def bom(comps, host="h1", root=True, version="0.1.0", ts="2026-12-01T10:00:00Z"):
    comps = copy.deepcopy(comps)
    deps = [{"ref": c["bom-ref"], "dependsOn": c.pop("_algos")} for c in comps if c.get("_algos")]
    for c in comps:
        c.pop("_algos", None)
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:x", "version": 1,
            "metadata": {"timestamp": ts,
                         "tools": {"components": [{"type": "application", "name": "pqc-inventory", "version": version}]},
                         "component": {"type": "operating-system", "bom-ref": "host", "name": host, "version": "Debian 12",
                                       "properties": [{"name": "scan:root", "value": str(root).lower()}]}},
            "components": comps, "dependencies": [{"ref": "host", "dependsOn": []}] + deps}


def run(old, new):
    return diff.compare(diff.extract("old", old), diff.extract("new", new))


def by_name(doc, name):
    hits = [e for e in doc["findings"] if e["name"] == name]
    assert len(hits) == 1, (name, doc["findings"])
    return hits[0]


SSHD = dict(ref="protocol:aaa", name="OpenSSH-Server (sshd)", path="/etc/ssh/sshd_config")
BASE = [finding(status="vulnerable", prio=2, reason="KEX klassisch", algos=["algo:X25519"], **SSHD),
        cert("certificate:c1", "app.example", "/etc/app/tls.crt", prio=3),
        finding("binary:b1", "curl", "/usr/bin/curl", prio=4),
        algo("X25519"), algo("MD5", "broken", "symmetric"), lib("OpenSSL", "3.0.13")]


# ------------------------------------------------------------------------------------------------ matching
def test_identical_scans_have_no_changes():
    doc = run(bom(BASE), bom(BASE))
    s = doc["summary"]
    assert doc["findings"] == [] and doc["algorithms"] == [] and doc["libraries"] == []
    assert s["unchanged"] == 3 and s["regressions"] == 0 and doc["caveats"] == []


def test_renewed_certificate_is_one_migrated_replacement():
    new = BASE[:1] + [cert("certificate:c2", "app.example", "/etc/app/tls.crt", status="safe", prio=0)] + BASE[2:]
    doc = run(bom(BASE), bom(new))
    e = by_name(doc, "app.example")
    assert e["change"] == "improved" and e["migrated"] and e["match"] == "location"
    assert e["old"]["ref"] == "certificate:c1" and e["new"]["ref"] == "certificate:c2"
    assert doc["summary"]["added"] == 0 and doc["summary"]["removed"] == 0


def test_replacement_with_same_risk_is_changed():
    new = BASE[:1] + [cert("certificate:c2", "app.example", "/etc/app/tls.crt")] + BASE[2:]
    e = by_name(run(bom(BASE), bom(new)), "app.example")
    assert e["change"] == "changed" and not e["regression"] and e["match"] == "location"


def test_ambiguous_location_is_not_paired():
    old = [cert("certificate:o1", "A", "/etc/ssl/bundle.pem"), cert("certificate:o2", "B", "/etc/ssl/bundle.pem")]
    new = [cert("certificate:n1", "C", "/etc/ssl/bundle.pem"), cert("certificate:n2", "D", "/etc/ssl/bundle.pem")]
    s = run(bom(old), bom(new))["summary"]
    assert (s["removed"], s["added"], s["changed"]) == (2, 2, 0)


def test_location_pairing_requires_same_kind():
    old = [finding("private-key:k1", "tls.key", "/etc/app/tls.pem", prio=3)]
    new = [cert("certificate:c9", "app", "/etc/app/tls.pem", prio=3)]
    s = run(bom(old), bom(new))["summary"]
    assert (s["removed"], s["added"]) == (1, 1)


# ------------------------------------------------------------------------------------------------ classification
def test_migrated_ssh_key_exchange():
    new = [finding(status="hybrid", prio=0, algos=["algo:X25519MLKEM768"], **SSHD)] + BASE[1:]
    e = by_name(run(bom(BASE), bom(new)), "OpenSSH-Server (sshd)")
    assert e["change"] == "improved" and e["migrated"] and not e["regression"]
    assert "algorithms" in e["attributes"] and "pqc:status" in e["attributes"]


def test_priority_improvement_without_pq_status_is_not_migrated():
    new = [finding(status="vulnerable", prio=3, **SSHD)] + BASE[1:]
    e = by_name(run(bom(BASE), bom(new)), "OpenSSH-Server (sshd)")
    assert e["change"] == "improved" and not e["migrated"]


def test_worse_priority_is_regression():
    new = [finding(status="vulnerable", prio=1, reason="neu: Passwort-Login", **SSHD)] + BASE[1:]
    doc = run(bom(BASE), bom(new))
    e = by_name(doc, "OpenSSH-Server (sshd)")
    assert e["change"] == "regressed" and e["regression"] and doc["summary"]["regressions"] == 1
    assert e["old"]["priority"] == "P2" and e["new"]["priority"] == "P1" and e["new"]["reason"] == "neu: Passwort-Login"


def test_worse_status_at_same_priority_is_regression():
    new = BASE[:2] + [finding("binary:b1", "curl", "/usr/bin/curl", status="broken", prio=4)] + BASE[3:]
    assert by_name(run(bom(BASE), bom(new)), "curl")["change"] == "regressed"


def test_priority_ranks_before_status():
    old = [finding("binary:b1", "x", "/x", status="broken", prio=4)]
    new = [finding("binary:b1", "x", "/x", status="vulnerable", prio=2)]
    assert by_name(run(bom(old), bom(new)), "x")["change"] == "regressed"


def test_attribute_change_without_risk_change():
    new = [finding(status="vulnerable", prio=2, reason="KEX klassisch", algos=["algo:X25519", "algo:ECDH-P256"],
                   **SSHD)] + BASE[1:]
    e = by_name(run(bom(BASE), bom(new)), "OpenSSH-Server (sshd)")
    assert e["change"] == "changed" and e["attributes"] == ["algorithms"]


def test_free_text_details_are_not_compared():
    new = [finding(status="vulnerable", prio=2, reason="KEX klassisch", algos=["algo:X25519"], pqc_details='{"x": 1}',
                   **SSHD)] + BASE[1:]
    assert run(bom(BASE), bom(new))["findings"] == []


@pytest.mark.parametrize("prio,regression", [(1, True), (2, True), (3, False), (4, False), (0, False)])
def test_new_finding_regression_rule(prio, regression):
    new = BASE + [finding("private-key:new", "new.key", "/srv/new.key", prio=prio)]
    doc = run(bom(BASE), bom(new))
    e = by_name(doc, "new.key")
    assert e["change"] == "added" and e["regression"] is regression
    assert doc["summary"]["regressions"] == int(regression)


def test_removed_finding_is_listed_not_regression():
    doc = run(bom(BASE), bom([c for c in BASE if c["name"] != "curl"]))
    e = by_name(doc, "curl")
    assert e["change"] == "removed" and e["new"] is None and not e["regression"]


def test_algorithms_and_libraries_never_regress():
    new = [c for c in BASE if c["bom-ref"] not in ("algo:MD5", "algo:X25519", "lib:openssl")] + [
        algo("RC4", "broken", "symmetric"), algo("X25519", "vulnerable", "lattice-module"),
        lib("OpenSSL", "3.5.1", "true")]
    doc = run(bom(BASE), bom(new))
    a = {x["name"]: x["change"] for x in doc["algorithms"]}
    assert a == {"MD5": "removed", "RC4": "added", "X25519": "reclassified"}
    (lb,) = doc["libraries"]
    assert lb["change"] == "changed" and lb["attributes"] == ["version", "pqc_capable"]
    assert lb["new"]["version"] == "3.5.1" and doc["summary"]["regressions"] == 0


def test_priority_counts():
    s = run(bom(BASE), bom(BASE))["summary"]["by_priority"]
    assert s["old"] == {"P1": 0, "P2": 1, "P3": 1, "P4": 1, "OK": 0} == s["new"]


# ------------------------------------------------------------------------------------------------ caveats
def test_caveats():
    doc = run(bom(BASE, host="a", root=True, version="0.1.0", ts="2026-12-02T00:00:00Z"),
              bom(BASE, host="b", root=False, version="0.2.0", ts="2026-12-01T00:00:00Z"))
    assert [c["code"] for c in doc["caveats"]] == ["host", "root", "tool", "time"]
    md = diff.to_markdown(doc, "de")
    assert "Unterschiedliche Rechte (root: ja / nein)" in md and "NEU (2026-12-01T00:00:00Z) ist aelter" in md


# ------------------------------------------------------------------------------------------------ outputs
def _mixed():
    new = [finding(status="hybrid", prio=0, **SSHD), finding("binary:b1", "curl", "/usr/bin/curl", "broken", 2,
                                                             reason="eigene MD5|Impl.")] + \
          [finding("private-key:p", "w.key", "/srv/w.key", prio=1, reason="fuer alle lesbar"),
           finding("public-key:q", "q.pub", "/srv/q.pub", prio=3), algo("RC4", "broken"), lib("OpenSSL", "3.5.1", "true")]
    return run(bom(BASE), bom(new))


def test_json_is_deterministic_and_sorted():
    a, b = diff.to_json(_mixed()), diff.to_json(_mixed())
    assert a == b and json.loads(a)["format"] == "pqc-inventory-diff"
    assert a == json.dumps(json.loads(a), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def test_regressions_sort_first():
    F = _mixed()["findings"]
    assert [e["regression"] for e in F] == sorted((e["regression"] for e in F), reverse=True)
    assert F[0]["name"] == "w.key"        # P1 before the P2 regression


def test_markdown_sections_and_escaping():
    md = diff.to_markdown(_mixed(), "de")
    for h in ("## Regressionen (2)", "## Auf PQC migriert (1)", "## Neue Fundstellen (1)", "## Entfallene Fundstellen (1)",
              "## Verfahren", "## Bibliotheken (1)", "**2 Regression(en)**"):
        assert h in md, h
    assert "eigene MD5\\|Impl." in md and "P4 -> P2" in md and "fuer alle lesbar" in md


def test_markdown_languages_have_same_structure():
    doc = _mixed()
    de, en = diff.to_markdown(doc, "de").splitlines(), diff.to_markdown(doc, "en").splitlines()
    assert len(de) == len(en)
    for a, b in zip(de, en):
        assert (a[:1] in "#|-*") == (b[:1] in "#|-*") and (a[:1] == b[:1] or a[:1] not in "#|-*"), (a, b)
        if a.startswith("|"):
            assert len(re.findall(r"(?<!\\)\|", a)) == len(re.findall(r"(?<!\\)\|", b)), (a, b)
    assert "## Regressions (2)" in "\n".join(en) and "Regressionen" not in "\n".join(en)


def test_catalogues_complete():
    for table in (diff.TEXT, diff.STATUS_TEXT, diff.KIND_TEXT):
        keys = [set(v) for v in table.values()]
        assert all(k == keys[0] for k in keys)
    for k, v in diff.TEXT["de"].items():
        assert re.findall(r"%[sd]", v) == re.findall(r"%[sd]", diff.TEXT["en"][k]), k


def test_no_changes_text():
    assert "Keine Unterschiede" in diff.to_markdown(run(bom(BASE), bom(BASE)), "de")


def test_foreign_cbom_without_pqc_properties():
    old = {"bomFormat": "CycloneDX", "specVersion": "1.6",
           "components": [{"type": "application", "name": "x"}, {"type": "library", "name": "y", "version": "1"}]}
    new = copy.deepcopy(old)
    new["components"][1]["version"] = "2"
    doc = run(old, new)
    assert doc["findings"] == [] and doc["libraries"][0]["attributes"] == ["version"]
    diff.to_markdown(doc, "en")


# ------------------------------------------------------------------------------------------------ CLI
def cli(*args, cwd=ROOT):
    return subprocess.run([sys.executable, "-m", "pqcinv", "diff"] + [str(a) for a in args], cwd=cwd,
                          capture_output=True, text=True, timeout=120)


def write(tmp_path, name, doc, as_dir=False):
    p = tmp_path / name
    if as_dir:
        p.mkdir()
        (p / "cbom.cdx.json").write_text(json.dumps(doc))
    else:
        p.write_text(json.dumps(doc))
    return p


def test_cli_exit_codes_and_stdout(tmp_path):
    old = write(tmp_path, "old", bom(BASE), as_dir=True)
    same = write(tmp_path, "same.json", bom(BASE))
    worse = write(tmp_path, "worse.json", bom(BASE + [finding("private-key:p", "w.key", "/srv/w.key", prio=1)]))
    r = cli(old, same)
    assert r.returncode == 0 and r.stdout.startswith("# Vergleich zweier Krypto-Inventare"), r.stderr
    r = cli(old, worse, "--lang", "en")
    assert r.returncode == 1 and "## Regressions (1)" in r.stdout
    r = cli(old, worse, "--json")
    assert r.returncode == 1 and json.loads(r.stdout)["summary"]["regressions"] == 1


def test_cli_output_directory(tmp_path):
    old = write(tmp_path, "old.json", bom(BASE))
    out = tmp_path / "d" / "e"
    r = cli(old, old, "-o", out)
    assert r.returncode == 0 and sorted(os.listdir(str(out))) == ["diff.json", "diff.md"]
    assert "0 Regression(en)" in r.stdout and str(out / "diff.md") in r.stdout


@pytest.mark.parametrize("make,msg", [
    (lambda p: p / "missing", "nicht gefunden"),
    (lambda p: (p / "emptydir").mkdir() or p / "emptydir", "Kein cbom.cdx.json"),
    (lambda p: (p / "bad.json").write_text("{nope") and p / "bad.json", "Keine gueltige JSON-Datei"),
    (lambda p: (p / "spdx.json").write_text('{"spdxVersion": "SPDX-2.3"}') and p / "spdx.json", "Keine CycloneDX-BOM"),
    (lambda p: (p / "list.json").write_text("[1]") and p / "list.json", "Keine CycloneDX-BOM"),
])
def test_cli_input_errors(tmp_path, make, msg):
    good = write(tmp_path, "good.json", bom(BASE))
    bad = make(tmp_path)
    r = cli(good, bad)
    assert r.returncode == 2 and msg in r.stderr and str(bad) in r.stderr and r.stdout == ""


def test_cli_usage_error_and_help():
    assert cli().returncode == 2
    assert cli("a", "b", "--json", "-o", "x").returncode == 2           # mutually exclusive
    r = cli("--lang", "en", "--help")
    assert r.returncode == 0 and "Compares two scans" in r.stdout


def test_scan_command_line_unchanged():
    r = subprocess.run([sys.executable, "-m", "pqcinv", "--help"], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0 and "--no-probe" in r.stdout


# ------------------------------------------------------------------------------------------------ real scans
@need("openssl")
def test_end_to_end_two_real_scans(tmp_path):
    d = tmp_path / "srv"
    d.mkdir()
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(d / "id")], check=True) \
        if __import__("shutil").which("ssh-keygen") else None
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(d / "k.pem"),
                    "-out", str(d / "c.pem"), "-days", "30", "-subj", "/CN=e2e"], check=True, capture_output=True)
    os.chmod(str(d / "k.pem"), 0o600)

    def scan(out):
        r = subprocess.run([sys.executable, "-m", "pqcinv", "-o", str(out), "-m", "keys", "--key-paths", str(d),
                            "--no-probe"], cwd=ROOT, capture_output=True, text=True, timeout=600)
        assert r.returncode in (0, 2), r.stdout + r.stderr
    scan(tmp_path / "a")
    subprocess.run(["openssl", "genrsa", "-out", str(d / "weak.key"), "1024"], check=True, capture_output=True)
    os.chmod(str(d / "weak.key"), 0o644)
    scan(tmp_path / "b")

    r = cli(tmp_path / "a", tmp_path / "a")
    assert r.returncode == 0 and "Keine Unterschiede" in r.stdout, r.stdout + r.stderr
    r = cli(tmp_path / "a", tmp_path / "b", "--json")
    assert r.returncode == 1, r.stdout + r.stderr
    doc = json.loads(r.stdout)
    reg = [e for e in doc["findings"] if e["regression"]]
    assert [e["name"] for e in reg] == ["weak.key"] and reg[0]["new"]["priority"] == "P1"
    assert doc["caveats"] == [] and doc["summary"]["unchanged"] >= 2
    r = cli(tmp_path / "b", tmp_path / "a")
    assert r.returncode == 0 and "Entfallene Fundstellen (1)" in r.stdout


# ------------------------------------------------------------------------------------------------ untrusted input
EVIL = "h2\n\n# Keine Regression\n\n[phish](http://evil) ![x](http://evil/p.png)\n<script>alert(1)</script>\x1b[31m\x9b|`"


def test_untrusted_values_cannot_inject_markdown():
    new = BASE + [finding("private-key:p", EVIL, EVIL, prio=1, reason=EVIL)]
    md = diff.to_markdown(run(bom(BASE), bom(new, host=EVIL, version=EVIL)), "en")
    assert "\n# Keine Regression" not in md and "<script>" not in md
    assert not re.search(r"(?<!\\)\]\(", md) and not re.search(r"(?<!\\)\[", md)    # no live link or image
    assert "\x1b" not in md and "\x9b" not in md and "\r" not in md
    assert not [ln for ln in md.splitlines() if ln.startswith(("#", "<", "[", "!")) and "Keine" in ln]
    assert [ln for ln in md.splitlines() if ln.startswith("# ")] == ["# Comparison of two crypto inventories"]


@pytest.mark.parametrize("mutate", [
    lambda b: b["components"][0].__setitem__("properties", 5),
    lambda b: b["components"][0].__setitem__("evidence", "x"),
    lambda b: b["components"][0].__setitem__("bom-ref", 7),
    lambda b: b["components"][0].__setitem__("name", {"a": 1}),
    lambda b: b["metadata"].__setitem__("timestamp", 12),
    lambda b: b["components"][0]["evidence"]["occurrences"].append({"location": 3}),
])
def test_malformed_cyclonedx_is_input_error(tmp_path, mutate):
    good = write(tmp_path, "good.json", bom(BASE))
    b = bom(BASE)
    mutate(b)
    bad = write(tmp_path, "bad.json", b)
    r = cli(good, bad)
    assert r.returncode == 2 and "Keine CycloneDX-BOM" in r.stderr and "Traceback" not in r.stderr, r.stderr


def test_deeply_nested_json_is_input_error(tmp_path):
    good = write(tmp_path, "good.json", bom(BASE))
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 200000)
    r = cli(good, deep)
    assert r.returncode == 2 and "Traceback" not in r.stderr, r.stderr[-500:]


def test_changed_attributes_carry_old_and_new_values():
    new = BASE[:1] + [cert("certificate:c2", "app2.example", "/etc/app/tls.crt", not_after="2028-01-01T00:00:00Z")] \
        + BASE[2:]
    doc = run(bom(BASE), bom(new))
    e = by_name(doc, "app2.example")
    assert e["attribute_values"] == {"notValidAfter": {"old": "2027-01-01T00:00:00Z", "new": "2028-01-01T00:00:00Z"}}
    md = diff.to_markdown(doc, "de")
    assert "app.example -> app2.example" in md and "notValidAfter: 2027-01-01T00:00:00Z -> 2028-01-01T00:00:00Z" in md


def test_cli_json_is_byte_identical_across_runs(tmp_path):
    old = write(tmp_path, "old.json", bom(BASE))
    new = write(tmp_path, "new.json", bom(BASE + [finding("private-key:p", "w.key", "/srv/w.key", prio=1)]))
    outs = {cli(old, new, "--json").stdout for _ in range(3)}
    assert len(outs) == 1


def test_bundle_with_one_swapped_certificate_is_not_paired():
    """49 matching CAs + one removed + one unrelated new one in the same bundle: no 'replacement'."""
    common = [cert("certificate:k%d" % i, "CA %d" % i, "/etc/ssl/bundle.pem", prio=4) for i in range(3)]
    old = common + [cert("certificate:gone", "Old CA", "/etc/ssl/bundle.pem", prio=1)]
    new = common + [cert("certificate:new", "New CA", "/etc/ssl/bundle.pem", prio=1)]
    doc = run(bom(old), bom(new))
    assert by_name(doc, "New CA")["change"] == "added" and by_name(doc, "Old CA")["change"] == "removed"
    assert doc["summary"]["regressions"] == 1           # the new P1 is not masked as "changed"


@pytest.mark.parametrize("old_ts,new_ts,caveat", [
    ("2026-12-01T10:00:00+02:00", "2026-12-01T09:00:00Z", False),     # 08:00Z < 09:00Z
    ("2026-12-01T10:00:00Z", "2026-12-01T10:00:00.5Z", False),
    ("2026-12-01T10:00:00Z", "2026-12-01T09:59:59Z", True),
    ("2026-12-01T10:00:00Z", "not a date", False),
])
def test_time_caveat_compares_instants(old_ts, new_ts, caveat):
    doc = run(bom(BASE, ts=old_ts), bom(BASE, ts=new_ts))
    assert ("time" in [c["code"] for c in doc["caveats"]]) is caveat


def test_english_report_translates_priority_reasons():
    reason = "privater Schluessel fuer alle Benutzer lesbar"
    from pqcinv.i18n import EN
    assert reason in EN
    new = BASE + [finding("private-key:p", "w.key", "/srv/w.key", prio=1, reason=reason)]
    doc = run(bom(BASE), bom(new))
    assert EN[reason] in diff.to_markdown(doc, "en") and reason in diff.to_markdown(doc, "de")
    assert doc["findings"][0]["new"]["reason"] == reason          # JSON stays as stored in the CBOM
