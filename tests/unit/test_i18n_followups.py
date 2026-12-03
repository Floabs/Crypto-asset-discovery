"""0014 output-i18n-followups: English CBOM text layer and --lang auto."""
import copy
import json
import os
import subprocess
import sys

import pytest

from conftest import ROOT
from pqcinv import output
from pqcinv.i18n import Translator, resolve_lang
from test_i18n import _ctx
from test_merge import BASE, KEY, SSHD_BAD, bom, comp, props, scans, validate

EN = Translator("en")
LOCALE_VARS = ("LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG")


# ------------------------------------------------------------------------------------------------ resolve_lang
@pytest.mark.parametrize("env,want", [
    ({}, "en"),                                                         # nothing set = C locale
    ({"LANG": "de_AT.UTF-8@euro"}, "de"),
    ({"LANG": "de_DE.UTF-8", "LC_ALL": "en_GB.UTF-8"}, "en"),           # LC_ALL wins over LANG
    ({"LANG": "en_US.UTF-8", "LC_MESSAGES": "de_CH.UTF-8"}, "de"),      # LC_MESSAGES wins over LANG
    ({"LANG": "en_US.UTF-8", "LC_ALL": ""}, "en"),                      # empty LC_ALL does not count
    ({"LANG": "fr_FR.UTF-8"}, "en"),                                    # unsupported -> English
    ({"LANG": "fr_FR.UTF-8", "LANGUAGE": "fr:de:en"}, "de"),            # first supported LANGUAGE entry
    ({"LANG": "de_DE.UTF-8", "LANGUAGE": "en_GB"}, "en"),               # LANGUAGE before the locale
    ({"LC_ALL": "C.UTF-8", "LANGUAGE": "de"}, "en"),                    # C ignores LANGUAGE (gettext)
    ({"LANG": "POSIX", "LANGUAGE": "de"}, "en"),
    ({"LANG": "de", "LANGUAGE": ":"}, "de"),
])
def test_auto_resolution(env, want):
    assert resolve_lang("auto", env) == want


def test_explicit_language_never_reads_environment():
    for lang in ("de", "en"):
        assert resolve_lang(lang, {"LANG": "fr_FR.UTF-8"}) == lang
    assert resolve_lang("fr", {}) == "fr"            # validation is argparse's job


# ------------------------------------------------------------------------------------------------ CBOM text layer
def _cbom(lang="de"):
    return output.build_cbom(_ctx(lang))


def _by_name(bom_, name):
    return next(c for c in bom_["components"] if c["name"] == name)


def test_every_german_text_property_has_an_english_sibling():
    b = _cbom()
    n = 0
    for c in b["components"]:
        p = props(c)
        for de, en in output.EN_SIBLING.items():
            assert (de in p) == (en in p), (c["bom-ref"], de)
            if de in p and de != "pqc:flags":
                assert p[en] == EN.text(p[de]), (c["bom-ref"], de)
                n += 1
    assert n > 20


def test_world_readable_key_in_english():
    p = props(_by_name(_cbom(), "weak.key"))
    assert p["pqc:priority"] == "P1 kritisch" and p["pqc:priority_en"] == "P1 critical"
    assert "private key readable by all users" in p["pqc:priority_reason_en"]
    assert p["pqc:priority_reason"] == "privater Schluessel fuer alle Benutzer lesbar"     # German unchanged
    assert p["pqc:flags_en"] == "private key world-readable!; stored unencrypted; RSA < 2048 bits"
    assert p["pqc:status_en"] == "classically broken" and p["pqc:status_de"] == "klassisch gebrochen"
    assert p["pqc:purpose_en"] == EN.text("SSH-Host-Schluessel") != "SSH-Host-Schluessel"


def test_algorithm_recommendation_in_english():
    b = _cbom()
    p = props(comp(b, "algo:RSA-1024"))
    assert p["pqc:recommendation_en"] == EN.text(p["pqc:recommendation"])
    assert p["pqc:recommendation_en"] != p["pqc:recommendation"]
    assert p["pqc:status_en"] == EN.text(p["pqc:status_de"])


def test_english_names_only_for_composed_names():
    b = _cbom()
    proto = props(_by_name(b, "TLS-Dienst 0.0.0.0:443"))
    assert proto["pqc:name_en"] == EN.text("TLS-Dienst 0.0.0.0:443") != "TLS-Dienst 0.0.0.0:443"
    assert props(_by_name(b, "Passwort-Hashes (/etc/shadow)"))["pqc:name_en"] == "password hashes (/etc/shadow)"
    for host_named in ("CN=x", "weak.key", "cacerts", "app"):
        assert "pqc:name_en" not in props(_by_name(b, host_named)), host_named


def test_role_and_protection_siblings():
    b = _cbom()
    assert props(_by_name(b, "OpenPGP 1 x"))["pqc:role_en"] == EN.text("OpenPGP-Hauptschluessel")
    assert props(_by_name(b, "cacerts"))["pqc:protection_en"] == EN.text("Standardpasswort/leer")


def test_host_values_pass_through():
    """A value that only looks German stays as it is; overlong values are copied unchanged."""
    assert output._en("CN=x, ja") == "CN=x, ja"
    long = "privater Schluessel fuer alle Benutzer lesbar; " * 40
    assert output._en(long) == long


def test_text_layer_is_language_neutral_and_valid():
    a, b = _cbom("de"), _cbom("en")
    for x in (a, b):
        x.pop("serialNumber")
    assert json.dumps(a, sort_keys=True, default=sorted) == json.dumps(b, sort_keys=True, default=sorted)
    # schema validity: the fixture's notValidAfter is a bare date, so validate only the components with the layer
    a["components"] = [c for c in a["components"] if c.get("cryptoProperties", {}).get("assetType") != "certificate"]
    a["dependencies"] = [{"ref": "host", "dependsOn": []}]
    a["metadata"].pop("component")
    validate(json.loads(json.dumps(a, default=sorted)))


# ------------------------------------------------------------------------------------------------ merge
def _strip_en(b):
    b = copy.deepcopy(b)
    for c in b["components"]:
        c["properties"] = [p for p in c.get("properties", []) if not p["name"].endswith("_en")]
    return b


def _with_en(b):
    b = copy.deepcopy(b)
    for c in b["components"]:
        c["properties"] = c.get("properties", []) + [{"name": p["name"] + "_en", "value": EN.text(p["value"])}
                                                     for p in c.get("properties", [])
                                                     if p["name"] in ("pqc:priority", "pqc:priority_reason")]
    return b


def test_merge_ignores_text_layer_for_identity():
    old = _strip_en(bom(BASE + [SSHD_BAD, KEY], "web01", version="0.1.0", serial=1))
    new = _with_en(bom(BASE + [SSHD_BAD, KEY], "web02", version="0.2.0", serial=2))
    assert any(p["name"].endswith("_en") for c in new["components"] for p in c["properties"])
    b, doc = scans(old, new)
    for ref in ("protocol:sshd", "private-key:db"):
        assert props(comp(b, ref))["pqc:host_count"] == "2"
    assert not [c for c in doc["caveats"] if c["code"] == "algorithm_conflict"]
    b2, _ = scans(new, old)
    assert b == b2                                                       # still order-independent


# ------------------------------------------------------------------------------------------------ CLI
def _run(args, env):
    clean = {k: v for k, v in os.environ.items() if k not in LOCALE_VARS}
    return subprocess.run([sys.executable, "-m", "pqcinv"] + [str(a) for a in args], cwd=ROOT, capture_output=True,
                          text=True, timeout=600, env=dict(clean, **env))


def test_cli_auto_help_follows_locale():
    assert "output directory" in _run(["--lang", "auto", "--help"], {"LANG": "en_US.UTF-8"}).stdout
    assert "Ausgabeverzeichnis" in _run(["--lang", "auto", "--help"], {"LANG": "de_DE.UTF-8"}).stdout
    assert "output directory" in _run(["--lang=auto", "--help"], {"LC_ALL": "C"}).stdout
    r = _run(["--help"], {"LANG": "de_DE.UTF-8"})
    assert "auto" in r.stdout


def test_cli_auto_scan(tmp_path):
    out = tmp_path / "o"
    r = _run(["-o", out, "--lang", "auto", "-m", "configs", "--no-probe"], {"LANG": "fr_FR.UTF-8"})
    assert r.returncode in (0, 2), r.stderr
    assert "Language (--lang auto): en" in r.stdout
    assert "## 2. Migration priorities" in (out / "report.md").read_text()
    out2 = tmp_path / "o2"
    r = _run(["-o", out2, "--lang", "auto", "-m", "configs", "--no-probe"], {"LANG": "de_DE.UTF-8"})
    assert "Sprache (--lang auto): de" in r.stdout
    assert "## 2. Migrationsprioritaeten" in (out2 / "report.md").read_text()


def test_cli_auto_diff_and_merge(tmp_path):
    for n, host in ((1, "a"), (2, "b")):
        d = tmp_path / host
        d.mkdir()
        (d / "cbom.cdx.json").write_text(json.dumps(bom(BASE + [KEY], host, serial=n)))
    r = _run(["diff", tmp_path / "a", tmp_path / "b", "--lang", "auto"], {"LANG": "en_US.UTF-8"})
    assert r.returncode == 0, r.stderr
    assert "Comparison of two crypto inventories" in r.stdout
    r = _run(["diff", tmp_path / "a", tmp_path / "b", "--lang", "auto"], {"LANG": "de_DE.UTF-8"})
    assert "Vergleich" in r.stdout
    assert "auto" in _run(["diff", "--help"], {}).stdout
    r = _run(["merge", tmp_path / "a", tmp_path / "b", "-o", tmp_path / "m", "--lang", "auto"],
             {"LANG": "en_US.UTF-8"})
    assert r.returncode == 1, r.stderr                                   # P1 key in the fleet
    rep = (tmp_path / "m" / "report.md").read_text()
    r = _run(["merge", tmp_path / "a", tmp_path / "b", "-o", tmp_path / "m2", "--lang", "en"], {})
    assert rep == (tmp_path / "m2" / "report.md").read_text()
    r = _run(["merge", "--lang", "fr", tmp_path / "a"], {})
    assert r.returncode == 2 and "--lang" in r.stderr
