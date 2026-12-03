import json
import os
import subprocess

from conftest import need
from pqcinv.scanners.keys import KeyScanner, is_test_material, parse_openssh_private


def _sh(*cmd):
    subprocess.run(cmd, check=True, capture_output=True)


@need("openssl", "ssh-keygen")
def test_key_scanner_metadata_only(ctx, tmp_path):
    d = tmp_path / "material"
    d.mkdir()
    _sh("openssl", "genrsa", "-traditional", "-out", str(d / "legacy.key"), "1024")
    os.chmod(str(d / "legacy.key"), 0o644)
    _sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes",
        "-keyout", str(d / "api.key"), "-out", str(d / "api.crt"), "-days", "3650", "-subj", "/CN=api.test")
    os.chmod(str(d / "api.key"), 0o600)
    _sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "secret-pass", "-f", str(d / "id_ed25519"), "-C", "t@test")
    secrets = [open(str(d / f)).read() for f in ("legacy.key", "api.key", "id_ed25519")]

    KeyScanner(ctx).scan([str(d)])
    assets = ctx.inv.assets
    by = {(a["kind"], os.path.basename(a.get("path") or "")): a for a in assets}

    legacy = by[("private-key", "legacy.key")]
    assert legacy["key_algorithm"] == "RSA-1024" and legacy["status"] == "broken"
    assert any("weltlesbar" in f for f in legacy["flags"])

    cert = by[("certificate", "api.crt")]
    assert cert["subject"].endswith("CN=api.test") and cert["status"] == "vulnerable"
    assert "secp384r1" in cert["key_algorithm"] and cert["self_signed"]
    assert any("2030" in f for f in cert["flags"])
    assert by[("private-key", "api.key")]["spki"] == cert["spki"], "key and certificate must match by SPKI"

    ssh = by[("private-key", "id_ed25519")]
    assert ssh["key_algorithm"] == "ED25519" and ssh["encrypted"] is True
    assert by[("public-key", "id_ed25519.pub")]["spki"] == ssh["spki"]

    dump = json.dumps(assets, default=str)
    for s in secrets:
        body = [l for l in s.splitlines() if l and not l.startswith("-----")]
        assert not any(l in dump for l in body), "private key material leaked into the inventory"


@need("ssh-keygen")
def test_openssh_parser_reads_encrypted_rsa_without_passphrase(tmp_path):
    k = tmp_path / "id_rsa"
    _sh("ssh-keygen", "-q", "-t", "rsa", "-b", "3072", "-N", "pw", "-f", str(k))
    alg, bits, fp, enc = parse_openssh_private(k.read_bytes())
    expected = subprocess.run(["ssh-keygen", "-l", "-f", str(k) + ".pub"], capture_output=True, text=True).stdout
    assert (alg, bits, enc) == ("RSA", 3072, True)
    assert fp in expected


def test_test_material_detection():
    assert is_test_material("/opt/sdk/third_party/urllib3/dummyserver/certs/server.key")
    assert is_test_material("/usr/local/go/src/crypto/tls/testdata/x.pem")
    assert not is_test_material("/etc/ssl/private/site.key")
    assert not is_test_material("/opt/testapp/api.key")


@need("openssl")
def test_pem_certificate_is_parsed(ctx, tmp_path):
    """Regression: PEM blobs (bytes) were passed to a text-mode subprocess and every PEM certificate was lost."""
    d = tmp_path / "pki"
    d.mkdir()
    _sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-keyout", str(d / "srv.key"), "-out", str(d / "srv.crt"), "-days", "30", "-subj", "/CN=pem.test")
    KeyScanner(ctx).scan([str(d)])
    certs = [a for a in ctx.inv.assets if a["kind"] == "certificate"]
    assert len(certs) == 1 and certs[0]["subject"].endswith("CN=pem.test")
    assert certs[0]["status"] == "vulnerable" and "prime256v1" in certs[0]["key_algorithm"]
