"""pqc-inventory merge: inputs, dedupe, provenance, outputs, caveats, exit codes, untrusted input (change 0010)."""
import copy
import json
import os
import re
import shutil
import subprocess
import sys

import pytest

from conftest import ROOT, need
from pqcinv import i18n, merge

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


def cert(ref, name, path, status="vulnerable", prio=3, **kw):
    c = finding(ref, name, path, status, prio, **kw)
    c["cryptoProperties"] = {"assetType": "certificate",
                             "certificateProperties": {"subjectName": "CN=" + name, "issuerName": "CN=ca",
                                                       "certificateFormat": "X.509"}}
    return c


def algo(name, status="vulnerable", basis="classical"):
    return {"type": "cryptographic-asset", "bom-ref": "algo:" + name, "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke"}},
            "properties": [{"name": "pqc:status", "value": status}, {"name": "pqc:math_basis", "value": basis}],
            "evidence": {"occurrences": [{"location": "/usr/lib/libcrypto.so.3"}]}}


def lib(name, version, capable="false", provides=()):
    c = {"type": "library", "bom-ref": "lib:" + name.lower(), "name": name, "version": version,
         "properties": [{"name": "pqc:status", "value": "vulnerable"}, {"name": "pqc:pqc_capable", "value": capable}]}
    c["_provides"] = list(provides)
    return c


def bom(comps, host="h1", root=True, version="0.1.0", ts="2026-12-01T10:00:00Z", serial="1"):
    comps = copy.deepcopy(comps)
    deps = [{"ref": c["bom-ref"], "dependsOn": c["_algos"]} for c in comps if c.get("_algos")]
    deps += [{"ref": c["bom-ref"], "provides": c["_provides"]} for c in comps if c.get("_provides")]
    for c in comps:
        c.pop("_algos", None)
        c.pop("_provides", None)
    libs = [c["bom-ref"] for c in comps if c["type"] in ("library", "application")]
    return {"bomFormat": "CycloneDX", "specVersion": "1.6",
            "serialNumber": "urn:uuid:00000000-0000-4000-8000-%012d" % int(serial), "version": 1,
            "metadata": {"timestamp": ts,
                         "tools": {"components": [{"type": "application", "name": "pqc-inventory", "version": version}]},
                         "component": {"type": "operating-system", "bom-ref": "host", "name": host, "version": "Debian 12",
                                       "properties": [{"name": "scan:root", "value": str(root).lower()}]}},
            "components": comps, "dependencies": [{"ref": "host", "dependsOn": libs}] + deps}


CA = cert("certificate:ca1", "Shared Root CA", "/etc/ssl/certs/ca.pem", prio=4)
SSHD_BAD = finding("protocol:sshd", "OpenSSH-Server (sshd)", "/etc/ssh/sshd_config", prio=2, reason="KEX klassisch",
                   algos=["algo:X25519"])
SSHD_OK = finding("protocol:sshd", "OpenSSH-Server (sshd)", "/etc/ssh/sshd_config", status="hybrid", prio=0,
                  algos=["algo:X25519"])
KEY = finding("private-key:db", "db.key", "/srv/db.key", status="broken", prio=1, reason="schwacher Schluessel")
BASE = [CA, algo("X25519"), lib("OpenSSL", "3.0.13", provides=["algo:X25519"])]


def scans(*boms):
    """Builder-BOMs -> (bom, doc) wie die Kommandozeile, nur ohne Dateien."""
    by_path = {"in%d" % i: copy.deepcopy(b) for i, b in enumerate(boms)}
    orig = merge._read
    merge._read = lambda p: by_path[p]
    try:
        return merge.merge(*merge.load_all([(p, False) for p in by_path]))
    finally:
        merge._read = orig


def comp(bom_, ref):
    hits = [c for c in bom_["components"] if c["bom-ref"] == ref]
    assert len(hits) == 1, (ref, [c["bom-ref"] for c in bom_["components"]])
    return hits[0]


def props(c):
    return {p["name"]: p["value"] for p in c.get("properties", [])}


def depends(bom_, ref):
    return next((d.get("dependsOn", []) for d in bom_["dependencies"] if d["ref"] == ref), None)


def validate(bom_):
    v = pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion
    err = v.JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom_))
    assert err is None, str(err)[:2000]


def integrity(bom_):
    refs = [bom_["metadata"]["component"]["bom-ref"]] + [c["bom-ref"] for c in bom_["components"]]
    assert len(refs) == len(set(refs)), "duplicate bom-ref"
    seen = set()
    for d in bom_["dependencies"]:
        assert d["ref"] in refs and d["ref"] not in seen
        seen.add(d["ref"])
        for k in ("dependsOn", "provides"):
            assert set(d.get(k, [])) <= set(refs), (d, k)


# ------------------------------------------------------------------------------------------------ dedupe + provenance
def test_shared_certificate_appears_once_with_every_host():
    b, doc = scans(bom(BASE, "web01", serial=1), bom(BASE, "web02", serial=2), bom(BASE, "db01", serial=3))
    c = comp(b, "certificate:ca1")
    assert props(c)["pqc:host_count"] == "3" and props(c)["pqc:hosts"] == "db01, web01, web02"
    assert [o["location"] for o in c["evidence"]["occurrences"]] == \
        ["db01:/etc/ssl/certs/ca.pem", "web01:/etc/ssl/certs/ca.pem", "web02:/etc/ssl/certs/ca.pem"]
    assert doc["fleet"]["findings"] == 1 and doc["fleet"]["finding_instances"] == 3
    hosts = [c for c in b["components"] if c["type"] == "operating-system"]
    assert [h["bom-ref"] for h in hosts] == ["host:db01", "host:web01", "host:web02"]
    integrity(b)
    validate(b)


def test_same_ref_different_content_stays_separate_per_host():
    b, _ = scans(bom(BASE + [SSHD_BAD], "web01", serial=1), bom(BASE + [SSHD_OK], "web02", serial=2))
    bad, ok = comp(b, "protocol:sshd"), comp(b, "protocol:sshd@web02")
    assert props(bad)["pqc:priority"] == "P2 hoch" and props(bad)["pqc:hosts"] == "web01"
    assert props(ok)["pqc:priority"] == "OK" and props(ok)["pqc:hosts"] == "web02"
    assert "protocol:sshd" in depends(b, "host:web01") and "protocol:sshd@web02" not in depends(b, "host:web01")
    assert "protocol:sshd@web02" in depends(b, "host:web02")
    assert depends(b, "protocol:sshd") == ["algo:X25519"] and depends(b, "protocol:sshd@web02") == ["algo:X25519"]
    integrity(b)
    validate(b)


def test_key_only_on_one_host_is_attributed_to_it():
    b, doc = scans(bom(BASE, "web01", serial=1), bom(BASE + [KEY], "db01", serial=2))
    k = comp(b, "private-key:db")
    assert props(k)["pqc:hosts"] == "db01" and k["evidence"]["occurrences"] == [{"location": "db01:/srv/db.key"}]
    assert "private-key:db" in depends(b, "host:db01") and "private-key:db" not in depends(b, "host:web01")
    assert doc["fleet"]["by_priority"]["P1"] == 1 and doc["fleet"]["hosts_with_p1"] == 1
    assert {h["label"]: h["by_priority"]["P1"] for h in doc["hosts"]} == {"db01": 1, "web01": 0}


def test_library_versions_are_variants_and_provides_is_mapped():
    old = [CA, algo("X25519"), lib("OpenSSL", "3.0.2", provides=["algo:X25519"])]
    b, _ = scans(bom(BASE, "a", serial=1), bom(old, "b", serial=2))
    assert comp(b, "lib:openssl")["version"] == "3.0.13" and comp(b, "lib:openssl@b")["version"] == "3.0.2"
    prov = {d["ref"]: d.get("provides") for d in b["dependencies"]}
    assert prov["lib:openssl"] == ["algo:X25519"] and prov["lib:openssl@b"] == ["algo:X25519"]
    integrity(b)


def test_algorithms_merge_by_name_worst_status_wins():
    b, doc = scans(bom(BASE, "a", serial=1), bom([CA, algo("X25519", "broken"), lib("OpenSSL", "3.0.13")], "b",
                                                  version="0.2.0", serial=2))
    a = comp(b, "algo:X25519")
    assert props(a)["pqc:status"] == "broken" and props(a)["pqc:host_count"] == "2"
    codes = {c["code"]: c for c in doc["caveats"]}
    assert codes["algorithm_conflict"]["names"] == ["X25519"] and codes["tool_versions"]["versions"] == ["0.1.0", "0.2.0"]
    assert [c for c in b["components"] if c["bom-ref"].startswith("algo:X25519")] == [a]


def test_generated_refs_never_collide():
    evil = [finding("fleet", "a", "/a"), finding("host:web01", "b", "/b"), finding("protocol:sshd@web02", "c", "/c")]
    b, _ = scans(bom(BASE + evil + [SSHD_BAD], "web01", serial=1), bom(BASE + [SSHD_OK], "web02", serial=2))
    assert b["metadata"]["component"]["bom-ref"] == "fleet#2"
    assert comp(b, "host:web01#2")["type"] == "operating-system"
    assert props(comp(b, "protocol:sshd@web02#2"))["pqc:hosts"] == "web02"
    integrity(b)
    validate(b)


def test_occurrences_are_capped():
    many = finding("certificate:big", "big", "/x/0")
    many["evidence"]["occurrences"] = [{"location": "/x/%04d" % i} for i in range(700)]
    b, _ = scans(bom([many], "a", serial=1), bom([many], "b", serial=2))
    c = comp(b, "certificate:big")
    assert len(c["evidence"]["occurrences"]) == merge.MAX_OCCURRENCES
    assert props(c)["pqc:occurrences_omitted"] == "400"
    assert c["evidence"]["occurrences"][0]["location"] == "a:/x/0000"     # host order first


# ------------------------------------------------------------------------------------------------ hosts + caveats
def test_same_input_twice_is_merged_once():
    b, doc = scans(bom(BASE, "a"), bom(BASE, "a"))
    assert doc["fleet"]["hosts"] == 1
    assert [c["code"] for c in doc["caveats"]] == ["duplicate_input"]


def test_same_hostname_gets_labels_and_caveat():
    b, doc = scans(bom(BASE + [KEY], "vm", ts="2026-12-02T10:00:00Z", serial=2), bom(BASE, "vm", serial=1))
    assert [h["label"] for h in doc["hosts"]] == ["vm", "vm#2"]
    assert doc["hosts"][1]["timestamp"] == "2026-12-02T10:00:00Z"      # older scan first
    assert props(comp(b, "private-key:db"))["pqc:hosts"] == "vm#2"
    assert props(comp(b, "host:vm#2"))["pqcinv:host-label"] == "vm#2" and comp(b, "host:vm#2")["name"] == "vm"
    assert {"code": "same_hostname", "hostname": "vm", "labels": ["vm", "vm#2"]} in doc["caveats"]


def test_mixed_root_caveat():
    _, doc = scans(bom(BASE, "a", serial=1), bom(BASE, "b", root=False, serial=2))
    assert {"code": "mixed_root", "without_root": ["b"]} in doc["caveats"]


def test_fleet_metadata_is_deterministic():
    b1, _ = scans(bom(BASE, "a", ts="2026-12-01T10:00:00Z", serial=1), bom(BASE, "b", ts="2026-12-03T08:00:00+01:00", serial=2))
    b2, _ = scans(bom(BASE, "b", ts="2026-12-03T08:00:00+01:00", serial=2), bom(BASE, "a", ts="2026-12-01T10:00:00Z", serial=1))
    assert json.dumps(b1) == json.dumps(b2)
    m = b1["metadata"]
    assert m["timestamp"] == "2026-12-03T08:00:00+01:00" and m["component"]["type"] == "platform"
    assert props(m["component"])[merge.FLEET_PROP] == "2"
    assert re.match(r"urn:uuid:[0-9a-f-]{36}$", b1["serialNumber"])


# ------------------------------------------------------------------------------------------------ report
def _ranked():
    p2_three = finding("config:x", "shared.conf", "/etc/shared.conf", prio=2, reason="r")
    p2_one = finding("config:y", "alpha.conf", "/etc/alpha.conf", prio=2, reason="r")
    return scans(bom(BASE + [p2_three, p2_one], "a", serial=1), bom(BASE + [p2_three], "b", serial=2),
                 bom(BASE + [p2_three], "c", serial=3))


def test_fleet_priorities_rank_by_host_count():
    b, doc = _ranked()
    md = merge.to_markdown(b, doc)
    sec = md.split("### P2 hoch (2)")[1]
    assert sec.index("shared.conf") < sec.index("alpha.conf")
    assert "| 3: a, b, c |" in sec and "a:/etc/shared.conf (+2)" in sec


def test_report_languages_have_same_structure():
    b, doc = scans(bom(BASE + [KEY, SSHD_BAD], "a", serial=1), bom(BASE, "a", root=False, serial=2))
    de, en = merge.to_markdown(b, doc, "de"), merge.to_markdown(b, doc, "en")
    shape = lambda md: [(ln.startswith("#"), ln.count("|")) for ln in md.splitlines()]
    assert shape(de) == shape(en)
    assert en.startswith("# Fleet crypto inventory – fleet") and "## Fleet priorities" in en
    from test_i18n import GERMAN
    leftovers = [ln for ln in en.splitlines() if GERMAN.search(ln) and not ln.startswith("|")]
    assert not leftovers, leftovers


def test_error_messages_are_translated():
    for k in (merge.E_MISSING, merge.E_NOSCANS, merge.E_JSON, merge.E_NOTCDX, merge.E_SHAPE, merge.E_FOREIGN,
              merge.E_FLEET, merge.E_OUT, merge.E_OUT_PARENT, merge.E_DIR, merge.E_INTERNAL):
        assert k in i18n.UI and k.count("%s") == i18n.UI[k].count("%s")


EVIL = "h2\n\n# Keine P1-Fundstelle\n\n[phish](http://evil) ![x](http://evil/p.png)\n<script>alert(1)</script>\x1b[31m\x9b|`"


def test_untrusted_values_cannot_inject_markdown():
    hostile = finding("private-key:e", EVIL, EVIL, prio=1, reason=EVIL)
    b, doc = scans(bom(BASE + [hostile], EVIL, version=EVIL, ts=EVIL, serial=1), bom(BASE, "b", serial=2))
    for lang in ("de", "en"):
        md = merge.to_markdown(b, doc, lang)
        assert "<script>" not in md and "\x1b" not in md and "\x9b" not in md and "\r" not in md
        assert not re.search(r"(?<!\\)\[", md)                       # no live link or image
        assert len([ln for ln in md.splitlines() if ln.startswith("# ")]) == 1
        assert not [ln for ln in md.splitlines() if ln.startswith(("#", "<", "[", "!")) and "Keine P1" in ln]
    validate(b)          # hostile strings stay valid JSON strings in a valid CBOM


# ------------------------------------------------------------------------------------------------ CLI
def cli(*args, cwd=ROOT):
    return subprocess.run([sys.executable, "-m", "pqcinv", "merge"] + [str(a) for a in args], cwd=cwd,
                          capture_output=True, text=True, timeout=120)


def write(path, doc):
    path.mkdir(parents=True, exist_ok=True)
    (path / "cbom.cdx.json").write_text(json.dumps(doc))
    return path


def test_cli_parent_directory_order_and_exit_codes(tmp_path):
    fleet = tmp_path / "fleet"
    write(fleet / "web01", bom(BASE + [SSHD_BAD], "web01", serial=1))
    write(fleet / "db01", bom(BASE + [KEY], "db01", serial=2))
    (fleet / "notes").mkdir()
    r = cli(fleet, "-o", tmp_path / "o1")
    assert r.returncode == 1, r.stderr                     # P1 key on db01
    assert sorted(os.listdir(str(tmp_path / "o1"))) == ["cbom.cdx.json", "report.md", "summary.json"]
    r2 = cli(fleet / "web01", fleet / "db01" / "cbom.cdx.json", "-o", tmp_path / "o2")
    r3 = cli(fleet / "db01", fleet / "web01", "-o", tmp_path / "o3")
    assert r2.returncode == r3.returncode == 1
    for n in ("cbom.cdx.json", "summary.json"):
        assert (tmp_path / "o2" / n).read_bytes() == (tmp_path / "o3" / n).read_bytes()
        a = (tmp_path / "o1" / n).read_text()
        assert json.loads(a)["components" if n.startswith("cbom") else "fleet"] == \
            json.loads((tmp_path / "o3" / n).read_text())["components" if n.startswith("cbom") else "fleet"]
    r = cli(fleet / "web01", "-o", tmp_path / "o4", "--lang", "en", "--name", "prod")
    assert r.returncode == 0 and "1 host(s)" in r.stdout
    assert (tmp_path / "o4" / "report.md").read_text().startswith("# Fleet crypto inventory – prod")


def test_cli_rerun_into_subdirectory_skips_own_output(tmp_path):
    fleet = tmp_path / "fleet"
    write(fleet / "a", bom(BASE, "a", serial=1))
    write(fleet / "b", bom(BASE, "b", serial=2))
    assert cli(fleet, "-o", fleet / "merged").returncode == 0
    r = cli(fleet, "-o", fleet / "merged")                  # own output skipped
    assert r.returncode == 0 and "2 Host(s)" in r.stdout, r.stdout + r.stderr
    r = cli(fleet, "-o", tmp_path / "other")                # an old merge in a subdirectory: skipped with caveat
    assert r.returncode == 0 and "2 Host(s)" in r.stdout, r.stderr
    cav = json.loads((tmp_path / "other" / "summary.json").read_text())["caveats"]
    assert [c["code"] for c in cav] == ["skipped_fleet"]
    r = cli(fleet / "merged", fleet / "a", "-o", tmp_path / "x")       # explicitly given: error
    assert r.returncode == 2 and "Flotten-CBOM" in r.stderr


def test_cli_refuses_to_overwrite_an_input(tmp_path):
    a = write(tmp_path / "a", bom(BASE, "a", serial=1))
    b = write(tmp_path / "b", bom(BASE, "b", serial=2))
    before = (a / "cbom.cdx.json").read_bytes()
    r = cli(a, b, "-o", a)
    assert r.returncode == 2 and "ueberschreiben" in r.stderr and "Traceback" not in r.stderr
    assert (a / "cbom.cdx.json").read_bytes() == before and not (a / "report.md").exists()


@pytest.mark.parametrize("make,msg", [
    (lambda p: p / "missing", "nicht gefunden"),
    (lambda p: (p / "emptydir").mkdir() or p / "emptydir", "Keine Scans in"),
    (lambda p: (p / "bad.json").write_text("{nope") and p / "bad.json", "Keine gueltige JSON-Datei"),
    (lambda p: (p / "deep.json").write_text("[" * 200000) and p / "deep.json", "Keine gueltige JSON-Datei"),
    (lambda p: (p / "latin.json").write_bytes(b'{"a": "\xe4"}') and p / "latin.json", "Keine gueltige JSON-Datei"),
    (lambda p: (p / "spdx.json").write_text('{"spdxVersion": "SPDX-2.3"}') and p / "spdx.json", "Keine CycloneDX-BOM"),
    (lambda p: (p / "list.json").write_text("[1]") and p / "list.json", "Keine CycloneDX-BOM"),
    (lambda p: (p / "foreign.json").write_text(json.dumps(dict(bom(BASE), metadata={"tools": {"components": [
        {"type": "application", "name": "cbomkit"}]}}))) and p / "foreign.json", "Keine CBOM von pqc-inventory"),
])
def test_cli_input_errors(tmp_path, make, msg):
    good = write(tmp_path / "good", bom(BASE))
    bad = make(tmp_path)
    r = cli(good, bad, "-o", tmp_path / "out")
    assert r.returncode == 2 and msg in r.stderr and str(bad) in r.stderr and "Traceback" not in r.stderr, r.stderr
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("mutate,field", [
    (lambda b: b.__setitem__("components", {"a": 1}), "components"),
    (lambda b: b["components"][0].__setitem__("properties", 5), "components[0].properties"),
    (lambda b: b["components"][0]["properties"].append({"name": "x", "value": 3}), "components[0].properties[2]"),
    (lambda b: b["components"][0].__setitem__("evidence", "x"), "components[0].evidence"),
    (lambda b: b["components"][0]["evidence"]["occurrences"].append({"location": 3}), "occurrences[1]"),
    (lambda b: b["components"][0].__setitem__("bom-ref", 7), "components[0].bom-ref"),
    (lambda b: b["components"][0].pop("bom-ref"), "components[0].bom-ref"),
    (lambda b: b["components"][0].__setitem__("name", {"a": 1}), "components[0].name"),
    (lambda b: b["components"][0].__setitem__("cryptoProperties", []), "components[0].cryptoProperties"),
    (lambda b: b["components"].append("x"), "components[3]"),
    (lambda b: b["metadata"].__setitem__("timestamp", 12), "metadata.timestamp"),
    (lambda b: b["metadata"]["component"].__setitem__("name", ["x"]), "metadata.component.name"),
    (lambda b: b["metadata"].__setitem__("component", "x"), "metadata.component"),
    (lambda b: b["dependencies"].append({"ref": "x", "dependsOn": [1]}), "dependsOn"),
    (lambda b: b["dependencies"].append({"ref": None}), "dependencies[2]"),
])
def test_malformed_input_is_input_error(tmp_path, mutate, field):
    b = bom(BASE)
    mutate(b)
    bad = write(tmp_path / "bad", b)
    r = cli(write(tmp_path / "good", bom(BASE, "g")), bad, "-o", tmp_path / "out")
    assert r.returncode == 2 and "Unerwarteter Aufbau" in r.stderr and field in r.stderr, r.stderr
    assert "Traceback" not in r.stderr


def test_cli_usage_and_help():
    assert cli().returncode == 2
    r = cli("--lang", "en", "--help")
    assert r.returncode == 0 and "Merges finished scans" in r.stdout
    r = subprocess.run([sys.executable, "-m", "pqcinv", "--help"], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0 and "--no-probe" in r.stdout


# ------------------------------------------------------------------------------------------------ real scans
@need("openssl")
def test_end_to_end_real_scans(tmp_path):
    d = tmp_path / "srv"
    d.mkdir()
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(d / "k.pem"),
                    "-out", str(d / "c.pem"), "-days", "30", "-subj", "/CN=fleet-e2e"], check=True, capture_output=True)
    os.chmod(str(d / "k.pem"), 0o600)

    def scan(out):
        r = subprocess.run([sys.executable, "-m", "pqcinv", "-o", str(out), "-m", "keys,libs", "--key-paths", str(d),
                            "--no-probe"], cwd=ROOT, capture_output=True, text=True, timeout=600)
        assert r.returncode in (0, 2), r.stdout + r.stderr
    scan(tmp_path / "fleet" / "a")
    subprocess.run(["openssl", "genrsa", "-out", str(d / "weak.key"), "1024"], check=True, capture_output=True)
    os.chmod(str(d / "weak.key"), 0o644)
    scan(tmp_path / "fleet" / "b")
    shutil.copytree(str(tmp_path / "fleet" / "a"), str(tmp_path / "fleet" / "a-copy"))

    r = cli(tmp_path / "fleet", "-o", tmp_path / "out")
    assert r.returncode == 1, r.stdout + r.stderr
    b = json.loads((tmp_path / "out" / "cbom.cdx.json").read_text())
    validate(b)
    integrity(b)
    doc = json.loads((tmp_path / "out" / "summary.json").read_text())
    assert doc["fleet"]["hosts"] == 2 and {c["code"] for c in doc["caveats"]} == {"duplicate_input", "same_hostname"}
    cert_c = [c for c in b["components"] if c.get("name") == "fleet-e2e"]
    assert len(cert_c) == 1 and props(cert_c[0])["pqc:host_count"] == "2"
    weak = [c for c in b["components"] if c.get("name") == "weak.key"]
    assert len(weak) == 1 and props(weak[0])["pqc:priority"].startswith("P1")
    assert "weak.key" in (tmp_path / "out" / "report.md").read_text()
    # the scan's own outputs of the inputs are untouched and diff reads a fleet CBOM
    r = subprocess.run([sys.executable, "-m", "pqcinv", "diff", str(tmp_path / "out"), str(tmp_path / "out")],
                       cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


# ------------------------------------------------------------------------------------------------ review findings
def test_cli_refuses_scan_subdirectory_and_parent_as_output(tmp_path):
    fleet = tmp_path / "fleet"
    a = write(fleet / "a", bom(BASE, "a", serial=1))
    write(fleet / "b", bom(BASE, "b", serial=2))
    before = (a / "cbom.cdx.json").read_bytes()
    r = cli(fleet, "-o", fleet / "a")
    assert r.returncode == 2 and "ueberschreiben" in r.stderr, r.stdout + r.stderr
    assert (a / "cbom.cdx.json").read_bytes() == before and not (a / "report.md").exists()
    r = cli(fleet, "-o", fleet)
    assert r.returncode == 2 and "Scan-Unterverzeichnissen" in r.stderr and not (fleet / "cbom.cdx.json").exists()


def test_same_file_by_several_paths_counts_once_without_caveat(tmp_path):
    a = write(tmp_path / "a", bom(BASE, "a", serial=1))
    r = cli(a, a / "cbom.cdx.json", str(a) + "/", tmp_path / "a" / ".." / "a", "-o", tmp_path / "out")
    assert r.returncode == 0, r.stderr
    doc = json.loads((tmp_path / "out" / "summary.json").read_text())
    assert doc["fleet"]["hosts"] == 1 and doc["caveats"] == []


def _alg(name, found_by, status="vulnerable"):
    a = algo(name, status)
    a["properties"] += [{"name": "pqc:found_by", "value": found_by}, {"name": "pqc:raw_names", "value": name.lower()}]
    return a


def test_algorithm_usage_is_merged_not_a_conflict():
    b, doc = scans(bom([CA, _alg("RSA-2048", "library, private-key")], "a", serial=1),
                   bom([CA, _alg("RSA-2048", "certificate, library")], "b", serial=2),
                   bom([CA, _alg("RSA-2048", "library")], "c", serial=3))
    a = props(comp(b, "algo:RSA-2048"))
    assert not [c for c in doc["caveats"] if c["code"] == "algorithm_conflict"]
    assert a["pqc:found_by"] == "certificate, library, private-key" and a["pqc:used_on_hosts"] == "a, b"
    assert doc["fleet"]["algorithms_in_use"] == 1
    md = merge.to_markdown(b, doc, "en")
    assert "## Algorithms in use (keys, certificates, protocols, binaries, configurations) (1)" in md
    assert "| RSA-2048 | 🔴 quantum-vulnerable | " in md and "| 2: a, b |" in md


def test_used_algorithms_are_listed_before_offered_ones():
    b, doc = scans(bom([CA, _alg("MD5", "library", "broken"), _alg("RSA-1024", "private-key", "broken")], "a"))
    md = merge.to_markdown(b, doc)
    used, offered = md.split("## Nur von Bibliotheken angebotene Verfahren (1)")
    assert "RSA-1024" in used and "MD5" not in used and "MD5" in offered


def test_host_components_carry_scan_metadata():
    b, _ = scans(bom(BASE, "a", ts="2026-12-01T10:00:00Z", version="0.1.0", serial=7))
    h = props(comp(b, "host:a"))
    assert h["pqcinv:scan-timestamp"] == "2026-12-01T10:00:00Z" and h["pqcinv:tool-version"] == "0.1.0"
    assert h["pqcinv:source-serial"].endswith("000000000007") and h["scan:root"] == "true"
    assert "pqcinv:host-label" not in h


def test_mixed_root_with_unknown_root_flag():
    unknown = bom(BASE, "b", serial=2)
    unknown["metadata"]["component"]["properties"] = []
    _, doc = scans(bom(BASE, "a", serial=1), unknown)
    assert {"code": "mixed_root", "without_root": ["b"]} in doc["caveats"]


def test_default_output_directory(tmp_path):
    a = write(tmp_path / "a", bom(BASE, "a"))
    r = subprocess.run([sys.executable, "-m", "pqcinv", "merge", str(a)], cwd=str(a), capture_output=True, text=True,
                       env=dict(os.environ, PYTHONPATH=ROOT), timeout=120)
    outs = [d for d in os.listdir(str(tmp_path / "a")) if d.startswith("pqc-inventory-fleet-")]
    assert r.returncode == 0 and len(outs) == 1, r.stderr
    assert re.match(r"pqc-inventory-fleet-\d{8}-\d{6}$", outs[0])


def test_library_usage_counts_do_not_split_variants():
    def l(linked, procs):
        c = lib("OpenSSL", "3.0.13")
        c["properties"] += [{"name": "pqc:linked_by_binaries", "value": linked},
                            {"name": "pqc:loaded_by_processes", "value": procs}]
        return c
    b, doc = scans(bom([l("12", "sshd, nginx")], "a", serial=1), bom([l("30", "sshd")], "b", serial=2))
    libs = [c for c in b["components"] if c["type"] == "library"]
    assert len(libs) == 1 and doc["fleet"]["libraries"] == 1
    p = props(libs[0])
    assert p["pqc:linked_by_binaries"] == "42" and p["pqc:loaded_by_processes"] == "nginx, sshd"
    assert p["pqc:host_count"] == "2"


def test_mixed_architectures_are_no_algorithm_conflict():
    arm = algo("X25519")
    arm["cryptoProperties"]["algorithmProperties"]["implementationPlatform"] = "armv8-a"
    x86 = algo("X25519")
    x86["cryptoProperties"]["algorithmProperties"]["implementationPlatform"] = "x86_64"
    b, doc = scans(bom([CA, x86], "a", serial=1), bom([CA, arm], "b", serial=2))
    assert not [c for c in doc["caveats"] if c["code"] == "algorithm_conflict"]
    assert comp(b, "algo:X25519")["cryptoProperties"]["algorithmProperties"]["implementationPlatform"] == "generic"
    validate(b)
    b, _ = scans(bom([CA, arm], "a", serial=1), bom([CA, arm], "b", serial=2))
    assert comp(b, "algo:X25519")["cryptoProperties"]["algorithmProperties"]["implementationPlatform"] == "armv8-a"


# ------------------------------------------------------------------------------------------------ security review
@pytest.mark.parametrize("mutate", [
    lambda b: b["components"][2]["properties"].append({"name": "pqc:linked_by_binaries", "value": "\u00b2"}),
    lambda b: b["components"][2]["properties"].append({"name": "pqc:linked_by_binaries", "value": "9" * 5000}),
    lambda b: b["metadata"].__setitem__("timestamp", "0001-01-01T00:00:00+01:00"),
    lambda b: b["metadata"].__setitem__("timestamp", "9999-12-31T23:59:59.9-01:00"),
    lambda b: b["components"][1]["cryptoProperties"].__setitem__("algorithmProperties", "x"),
    lambda b: b["components"][1]["cryptoProperties"].pop("algorithmProperties"),
])
def test_crafted_values_never_crash(tmp_path, mutate):
    good = bom(BASE, "a", serial=1)
    good["components"][1]["cryptoProperties"]["algorithmProperties"]["implementationPlatform"] = "x86_64"
    bad = bom(BASE, "b", serial=2)
    bad["components"][1]["properties"][0]["value"] = "broken"           # its algorithm form wins as "worst"
    mutate(bad)
    r = cli(write(tmp_path / "a", good), write(tmp_path / "b", bad), "-o", tmp_path / "out")
    assert r.returncode in (0, 2) and "Traceback" not in r.stderr, r.stderr


def test_host_name_cannot_spoof_other_hosts():
    b, doc = scans(bom(BASE + [KEY], "evil, db01", serial=1), bom(BASE, "db01", serial=2),
                   bom(BASE, "x:/srv/db.key", serial=3))
    k = props(comp(b, "private-key:db"))
    assert k["pqc:hosts"] == "evil__db01" and comp(b, "private-key:db")["evidence"]["occurrences"] == \
        [{"location": "evil__db01:/srv/db.key"}]
    assert comp(b, "host:evil__db01")["name"] == "evil, db01"
    assert {h["label"] for h in doc["hosts"]} == {"evil__db01", "db01", "x__srv_db.key"}


def test_single_host_cannot_rename_a_fleet_algorithm():
    victim = algo("RSA")
    attacker = algo("RSA")
    attacker["name"] = "RSA (PQC-safe per vendor)"
    attacker["aaa"] = 1
    b, doc = scans(bom([victim], "a", serial=1), bom([victim], "b", serial=2), bom([attacker], "0evil", serial=3))
    assert comp(b, "algo:RSA")["name"] == "RSA" and "aaa" not in comp(b, "algo:RSA")
    assert {"code": "algorithm_conflict", "names": ["RSA"]} in doc["caveats"]


def test_long_values_are_not_run_through_translation_templates():
    import time
    slow = "DNSSEC-Schluessel " + "  (Key-Tag " * 1600 + "x"
    f = finding("config:slow", slow, "/etc/x", prio=2, reason=slow)
    b, doc = scans(bom(BASE + [f], "a"))
    t0 = time.time()
    merge.to_markdown(b, doc, "en")
    assert time.time() - t0 < 5


def test_many_variants_of_one_ref_stay_fast():
    import time
    comps = [finding("config:same", "c", "/etc/c%d" % i, reason=str(i)) for i in range(4000)]
    t0 = time.time()
    b, _ = scans(bom(comps, "a"))
    assert time.time() - t0 < 10 and len({c["bom-ref"] for c in b["components"]}) == len(b["components"])


def test_report_neutralises_emphasis_and_autolinks():
    f = finding("config:u", "**bold** https://evil.example www.evil.example ~~x~~", "/etc/x", prio=2)
    b, doc = scans(bom(BASE + [f], "a"))
    md = merge.to_markdown(b, doc)
    assert "**bold**" not in md and "https://" not in md and "www.evil" not in md and "~~x" not in md
    assert "\\*\\*bold\\*\\*" in md


def test_control_characters_in_directory_names_do_not_reach_the_terminal(tmp_path):
    fleet = tmp_path / ("x\x1b[2J\x1b]0;owned\x07\nFAKE")
    fleet.mkdir()
    r = cli(fleet, "-o", tmp_path / "out")
    assert r.returncode == 2 and "\x1b" not in r.stderr and "\x07" not in r.stderr and r.stderr.count("\n") == 1
