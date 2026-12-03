"""Change 0002-lattice-confidence-classification: mathematical basis, lattice advisory, priorities, output."""
import datetime
import os
import sys
import types

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import pytest  # noqa: E402

from pqcinv.classify import classify  # noqa: E402
from pqcinv.core import Inventory  # noqa: E402
from pqcinv import output  # noqa: E402


@pytest.mark.parametrize("raw,name,basis", [
    ("mlkem768", "ML-KEM-768", "lattice-module"),
    ("ML-KEM-1024", "ML-KEM-1024", "lattice-module"),
    ("ml-dsa-44", "ML-DSA-44", "lattice-module"),
    ("ML-DSA-87", "ML-DSA-87", "lattice-module"),
    ("falcon-512", "FN-DSA (Falcon)", "lattice-ntru"),
    ("sntrup761", "NTRU", "lattice-ntru"),
    ("FrodoKEM-976-AES", "FrodoKEM", "lattice-unstructured"),
    ("slh-dsa-sha2-128s", "SLH-DSA", "hash"),
    ("LMS", "LMS", "hash"),
    ("xmss", "XMSS", "hash"),
    ("hqc-256", "HQC", "code"),
    ("Classic-McEliece-6688128", "Classic-McEliece", "code"),
    ("rsa2048", "RSA-2048", "classical"),
    ("X25519", "X25519", "classical"),
    ("aes-256-gcm", "AES-256-GCM", "symmetric"),
    ("sha384", "SHA-384", "symmetric"),
])
def test_basis(raw, name, basis):
    c = classify(raw)
    assert c["name"] == name
    assert c["basis"] == basis


@pytest.mark.parametrize("raw", ["mlkem768", "ml-dsa-65", "falcon-512", "X25519MLKEM768"])
def test_structured_lattice_has_advisory_and_stays_resistant(raw):
    c = classify(raw)
    assert c["status"] in ("safe", "hybrid")
    assert c["advisory"] and "Gitter" in c["advisory"]


@pytest.mark.parametrize("raw,status", [("mlkem768x25519-sha256", "hybrid"),
                                        ("sntrup761x25519-sha512", "hybrid")])
def test_hybrids_keep_status_and_carry_lattice_basis(raw, status):
    c = classify(raw)
    assert c["status"] == status
    assert c["basis"].startswith("lattice")


def test_hash_based_advisory_highlights_long_lived_use():
    for raw in ("slh-dsa-shake-256f", "lms", "xmss"):
        assert "langlebige" in classify(raw)["advisory"]


@pytest.mark.parametrize("raw,cnsa2", [
    ("ML-KEM-1024", True), ("ML-KEM-768", False), ("ML-DSA-87", True), ("ML-DSA-65", False),
    ("LMS", True), ("XMSS", True),
    # not part of CNSA 2.0 (was wrongly true in 0.1.0)
    ("SLH-DSA", False), ("falcon-1024", False), ("hqc-256", False), ("frodokem-1344", False),
])
def test_cnsa2(raw, cnsa2):
    assert classify(raw)["cnsa2"] is cnsa2


def test_recommendations_name_highest_level_and_hash_based():
    assert "ML-KEM-1024" in classify("ml-kem-768")["recommendation"]
    assert "ML-DSA-87" in classify("ml-dsa-44")["recommendation"]
    assert "SLH-DSA" in classify("ecdsa-sha2-nistp256")["recommendation"]
    assert "ML-KEM-1024" in classify("X25519")["recommendation"]


def test_baseline_scenarios_unchanged():
    assert classify("RSA-1024")["status"] == "broken"
    assert classify("X25519")["status"] == "vulnerable"
    assert classify("mlkem768x25519-sha256")["status"] == "hybrid"
    aes = classify("AES-128-GCM")
    assert (aes["status"], aes["nist_level"], aes["cnsa2"]) == ("safe", 1, False)


# ------------------------------------------------------------------ prioritisation
def _ctx():
    return types.SimpleNamespace(inv=Inventory(), started=datetime.datetime.now(datetime.timezone.utc),
                                 is_root=True, notes=[])


def test_low_level_lattice_config_gets_p4_with_lattice_reason():
    ctx = _ctx()
    a = ctx.inv.add("config", "oqs", path="/etc/x.conf", algorithms=["ML-KEM-768", "AES-256-GCM"])
    output.prioritize(ctx)
    assert a["priority"] == 4
    assert a["priority_reason"] == output.WHY_LATTICE_LEVEL
    assert a["pq_basis"] == ["lattice-module"]


def test_highest_level_lattice_is_ok():
    ctx = _ctx()
    a = ctx.inv.add("config", "oqs", path="/etc/y.conf", algorithms=["ML-KEM-1024", "AES-256-GCM", "SHA-384"])
    output.prioritize(ctx)
    assert a["priority"] == 0


def test_hash_based_signature_is_ok():
    ctx = _ctx()
    a = ctx.inv.add("config", "fw", path="/etc/fw.conf", algorithms=["LMS", "SHA-384"])
    output.prioritize(ctx)
    assert a["priority"] == 0
    assert a["pq_basis"] == ["hash"]


def test_long_lived_lattice_certificate_gets_hint():
    ctx = _ctx()
    a = ctx.inv.add("certificate", "root", path="/etc/pki/root.pem", algorithms=["ML-DSA-87"],
                    signature_algorithm="ML-DSA-87", key_algorithm="ML-DSA-87", not_after="2045-01-01")
    output.prioritize(ctx)
    assert a["priority"] == 4
    assert a["priority_reason"] == output.WHY_LATTICE_LONGLIVED


def test_reachable_classical_kex_still_p1():
    ctx = _ctx()
    a = ctx.inv.add("protocol", "tls", path="127.0.0.1:443", algorithms=["X25519"], kex=["X25519"],
                    kex_status="vulnerable", exposed=True)
    output.prioritize(ctx)
    assert a["priority"] == 1


def test_library_pqc_capable_includes_hash_and_code_based():
    ctx = _ctx()
    ctx.inv.lib("liblms", algorithms={"LMS", "SHA-256"})
    ctx.inv.lib("libplain", algorithms={"AES-256-GCM"})
    output.prioritize(ctx)
    assert ctx.inv.libraries["liblms"]["pqc_capable"] is True
    assert ctx.inv.libraries["liblms"]["pq_basis"] == ["hash"]
    assert ctx.inv.libraries["libplain"]["pqc_capable"] is False


# ------------------------------------------------------------------ output
def _scanned_ctx():
    ctx = _ctx()
    ctx.inv.add("config", "oqs", path="/etc/x.conf", algorithms=["ML-KEM-768"])
    ctx.inv.add("config", "fw", path="/etc/fw.conf", algorithms=["XMSS"])
    output.prioritize(ctx)
    return ctx


def test_summary_counts_pq_basis():
    s = output.summary(_scanned_ctx())
    assert s["by_pq_basis"] == {"lattice-module": 1, "hash": 1}


def test_report_has_trust_section_and_basis_column():
    rep = output.build_report(_scanned_ctx(), "cbom.cdx.json")
    assert "PQC-Vertrauenslage" in rep
    assert "hashbasiert" in rep and "Modul-Gitter" in rep
    assert "| Basis |" in rep
    assert "docs/pqc-vertrauenslage.md" in rep


def test_report_without_pqc_explains_shor_first():
    ctx = _ctx()
    ctx.inv.add("config", "ssh", path="/etc/ssh/sshd_config", algorithms=["X25519"])
    output.prioritize(ctx)
    assert "RSA/ECC" in "\n".join(output.pqc_trust_section(ctx.inv, output.summary(ctx)))


def test_cbom_carries_basis_and_advisory():
    cbom = output.build_cbom(_scanned_ctx())
    algos = {c["name"]: {p["name"]: p["value"] for p in c.get("properties", [])}
             for c in cbom["components"] if c.get("bom-ref", "").startswith("algo:")}
    assert algos["ML-KEM-768"]["pqc:math_basis"] == "lattice-module"
    assert "Gitter" in algos["ML-KEM-768"]["pqc:advisory"]
    assert algos["XMSS"]["pqc:math_basis"] == "hash"
    cfg = [c for c in cbom["components"] if c.get("name") == "oqs"][0]
    assert {p["name"]: p["value"] for p in cfg["properties"]}["pqc:pq_basis"] == "lattice-module"


def test_report_recommendation_not_truncated():
    """The priority table keeps only the text before the first '; ' - REC_KEM/REC_SIG must not contain one."""
    from pqcinv.classify import REC_KEM, REC_SIG
    assert "; " not in REC_KEM and "; " not in REC_SIG
