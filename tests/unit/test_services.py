"""Change 0009: databases, DNSSEC, Kubernetes, Kerberos KDC/keytabs and Postfix on fixture trees."""
import base64
import json
import os

import pytest

from pqcinv.output import build_cbom, build_report, prioritize, write_csv
from pqcinv.scanners import configs, services

AES_KEY = base64.b64encode(bytes(range(32))).decode()          # throwaway 32-byte fixture key
CLIENT_PW = "Fixture-Client-Pw-0009"


def w(root, rel, text, mode=None):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    if mode is not None:
        os.chmod(str(p), mode)
    return p


def assets(ctx, kind=None, prefix=""):
    return [a for a in ctx.inv.assets if (kind is None or a["kind"] == kind) and a["name"].startswith(prefix)]


def one(ctx, prefix, kind=None):
    hits = assets(ctx, kind, prefix)
    assert len(hits) == 1, [a["name"] for a in ctx.inv.assets]
    return hits[0]


def all_output(ctx):
    """Write every output (CBOM, report, CSV, raw) and return all text under the output directory."""
    prioritize(ctx)
    with open(os.path.join(ctx.out, "cbom.cdx.json"), "w") as f:
        json.dump(build_cbom(ctx), f, default=sorted)
    with open(os.path.join(ctx.out, "report.md"), "w") as f:
        f.write(build_report(ctx, "cbom.cdx.json"))
    write_csv(ctx, os.path.join(ctx.out, "findings.csv"))
    ctx.cmdlog.flush()
    txt = ""
    for dp, _, fns in os.walk(ctx.out):
        for fn in fns:
            with open(os.path.join(dp, fn), errors="replace") as f:
                txt += f.read()
    return txt


# ------------------------------------------------------------------------ PostgreSQL
def test_postgresql16_default_curve_is_single_classical(ctx, tmp_path):
    w(tmp_path, "etc/postgresql/16/main/postgresql.conf",
      "data_directory = '/var/lib/postgresql/16/main'\nssl = on\nlisten_addresses = '*'   # all\n"
      "ssl_cert_file = '/etc/ssl/certs/ssl-cert-snakeoil.pem'\n")
    w(tmp_path, "etc/postgresql/16/main/pg_hba.conf",
      "local all postgres peer\nhostssl all all 0.0.0.0/0 scram-sha-256\n")
    services.scan_postgresql(ctx, str(tmp_path), live=False)
    tls = one(ctx, "PostgreSQL 16 TLS")
    assert tls["path"] == "/etc/postgresql/16/main/postgresql.conf"
    assert tls["kex"] == ["prime256v1"] and tls["kex_status"] == "vulnerable"
    assert any("Harvest-now" in f for f in tls["flags"])
    assert any("nur eine Kurve" in f for f in tls["flags"])
    auth = one(ctx, "PostgreSQL 16 Authentisierung")
    assert auth["status"] == "safe" and auth["algorithms"] == ["SCRAM-SHA-256"]
    assert auth["path"] == "/etc/postgresql/16/main/pg_hba.conf"


def test_postgresql18_hybrid_groups_and_include_dir(ctx, tmp_path):
    w(tmp_path, "var/lib/pgsql/data/PG_VERSION", "18\n")
    w(tmp_path, "var/lib/pgsql/data/postgresql.conf",
      "ssl = on\nssl_groups = 'X25519:prime256v1'\ninclude_dir 'conf.d'\n")
    w(tmp_path, "var/lib/pgsql/data/conf.d/10-pqc.conf", "ssl_groups = 'X25519MLKEM768:X25519'\n")
    services.scan_postgresql(ctx, str(tmp_path), live=False)
    tls = one(ctx, "PostgreSQL 18 TLS")
    assert tls["kex"] == ["X25519MLKEM768", "X25519"]
    assert tls["kex_status"] == "hybrid"
    assert not any("Harvest-now" in f for f in tls["flags"])


def test_postgresql18_default_groups(ctx, tmp_path):
    w(tmp_path, "var/lib/postgres/data/PG_VERSION", "18")
    w(tmp_path, "var/lib/postgres/data/postgresql.conf", "ssl = on\n")
    services.scan_postgresql(ctx, str(tmp_path), live=False)
    tls = one(ctx, "PostgreSQL 18 TLS")
    assert tls["kex"] == ["X25519", "prime256v1"] and tls["kex_status"] == "vulnerable"
    assert "PostgreSQL >= 18" in tls["extra"]["kex_source"]


def test_postgresql_md5_is_broken(ctx, tmp_path):
    w(tmp_path, "var/lib/pgsql/13/data/PG_VERSION", "13")
    w(tmp_path, "var/lib/pgsql/13/data/postgresql.conf", "ssl = on\n")
    w(tmp_path, "var/lib/pgsql/13/data/pg_hba.conf",
      "host all all 10.0.0.0 255.0.0.0 md5\nhost all all 127.0.0.1/32 md5\n")
    services.scan_postgresql(ctx, str(tmp_path), live=False)
    auth = one(ctx, "PostgreSQL 13 Authentisierung")
    assert auth["status"] == "broken" and "MD5" in auth["algorithms"]
    assert "host/md5: 2" in auth["details"]
    assert auth["flags"][0].startswith("MD5-Passwortverfahren")


def test_postgresql_md5_method_with_scram_passwords_is_not_broken(ctx, tmp_path):
    w(tmp_path, "var/lib/postgresql/data/PG_VERSION", "16")
    w(tmp_path, "var/lib/postgresql/data/postgresql.conf", "ssl = on\n")
    w(tmp_path, "var/lib/postgresql/data/pg_hba.conf", "hostssl all all all md5\n")
    services.scan_postgresql(ctx, str(tmp_path), live=False)
    auth = one(ctx, "PostgreSQL 16 Authentisierung")
    assert auth["status"] == "safe"
    assert any("auf scram-sha-256 umstellen" in f for f in auth["flags"])


def test_postgresql_cleartext_password_over_plain_host_is_broken(ctx, tmp_path):
    w(tmp_path, "var/lib/postgresql/data/PG_VERSION", "16")
    w(tmp_path, "var/lib/postgresql/data/postgresql.conf", "ssl = off\nlisten_addresses = '*'\n")
    w(tmp_path, "var/lib/postgresql/data/pg_hba.conf", "host all all 0.0.0.0/0 password\n")
    services.scan_postgresql(ctx, str(tmp_path), live=False)
    tls = one(ctx, "PostgreSQL 16 TLS")
    assert tls["status"] == "broken" and tls["flags"][0].startswith("TLS deaktiviert")
    auth = one(ctx, "PostgreSQL 16 Authentisierung")
    assert auth["status"] == "broken"
    prioritize(ctx)
    assert tls["priority"] in (1, 2)


def test_postgresql_ssl_off_localhost_only_is_not_broken(ctx, tmp_path):
    w(tmp_path, "var/lib/postgresql/data/PG_VERSION", "16")
    w(tmp_path, "var/lib/postgresql/data/postgresql.conf", "ssl = off\n")
    services.scan_postgresql(ctx, str(tmp_path), live=False)
    tls = one(ctx, "PostgreSQL 16 TLS")
    assert tls["status"] != "broken" and "nur lokale Verbindungen" in tls["flags"][0]


def test_postgresql_unknown_version_does_not_guess_kex(ctx, tmp_path):
    w(tmp_path, "var/lib/postgresql/data/postgresql.conf", "ssl = on\n")
    services.scan_postgresql(ctx, str(tmp_path), live=False)
    tls = one(ctx, "PostgreSQL TLS")
    assert tls["kex"] == [] and any("Version unbekannt" in f for f in tls["flags"])


def test_pg_hba_parser_handles_separate_netmask():
    rows = services.parse_pg_hba("# c\nlocal all all peer\nhost all all 192.168.0.0 255.255.0.0 md5\n"
                                 "hostssl db u 10.0.0.0/8 cert clientcert=verify-full\n")
    assert rows == [("local", "peer", ""), ("host", "md5", "192.168.0.0"), ("hostssl", "cert", "10.0.0.0/8")]


# ---------------------------------------------------------------------- MySQL/MariaDB
def test_mysql_pqc_groups_and_client_password_never_copied(ctx, tmp_path):
    w(tmp_path, "etc/mysql/my.cnf", "[client]\npassword = %s\n!includedir /etc/mysql/mysql.conf.d/\n" % CLIENT_PW)
    w(tmp_path, "etc/mysql/mysql.conf.d/mysqld.cnf",
      "[mysqld]\nbind-address = 127.0.0.1\ntls_kex = X25519MLKEM768:secp256r1\nrequire_secure_transport=ON\n"
      "tls_version = TLSv1.2,TLSv1.3\n")
    w(tmp_path, "usr/sbin/mysqld", "")
    services.scan_mysql(ctx, str(tmp_path), live=False)
    tls = one(ctx, "MySQL TLS")
    assert tls["kex_status"] == "hybrid" and tls["kex"] == ["X25519MLKEM768", "secp256r1"]
    auth = one(ctx, "MySQL Authentisierung")
    assert auth["algorithms"] == [] and auth["status"] == "unknown" and "caching_sha2_password" in auth["details"]
    assert CLIENT_PW not in all_output(ctx)


def test_mariadb_native_password_is_broken(ctx, tmp_path):
    w(tmp_path, "etc/my.cnf", "!includedir /etc/my.cnf.d\n")
    w(tmp_path, "etc/my.cnf.d/server.cnf", "[mariadb]\ndefault_authentication_plugin = mysql_native_password\n"
                                           "ssl_cert = /etc/pki/tls/certs/db.pem\n")
    services.scan_mysql(ctx, str(tmp_path), live=False)
    auth = one(ctx, "MariaDB Authentisierung")
    assert auth["status"] == "broken"
    tls = one(ctx, "MariaDB TLS")
    assert tls["kex"] == [] and any("OpenSSL-Standard" in f for f in tls["flags"])
    assert any("require_secure_transport" in f for f in tls["flags"])


def test_mysql_tls_disabled_on_network_is_broken(ctx, tmp_path):
    w(tmp_path, "etc/my.cnf", "[mysqld]\nskip-ssl\nbind-address = 0.0.0.0\ntls_version = TLSv1,TLSv1.2\n")
    services.scan_mysql(ctx, str(tmp_path), live=False)
    tls = one(ctx, "MySQL TLS")
    assert tls["status"] == "broken" and tls["flags"][0].startswith("TLS deaktiviert")


def test_mariadb_unset_plugin_is_hint_not_finding(ctx, tmp_path):
    w(tmp_path, "etc/mysql/my.cnf", "!includedir /etc/mysql/mariadb.conf.d/\n")
    w(tmp_path, "etc/mysql/mariadb.conf.d/50-server.cnf", "[mysqld]\nbind-address = 127.0.0.1\n")
    services.scan_mysql(ctx, str(tmp_path), live=False)
    auth = one(ctx, "MariaDB Authentisierung")
    assert auth["status"] == "unknown" and "SHA-1" in auth["flags"][0]


def test_mysql_client_only_config_is_ignored(ctx, tmp_path):
    w(tmp_path, "etc/my.cnf", "[client]\nuser = x\n")
    services.scan_mysql(ctx, str(tmp_path), live=False)
    assert not assets(ctx)


# ---------------------------------------------------------------------------- DNSSEC
def rsa_dnskey(bits):
    mod = b"\x80" + b"\x01" * (bits // 8 - 1)
    return base64.b64encode(b"\x03\x01\x00\x01" + mod).decode()


def test_rsa_bits_from_dnskey():
    assert services.rsa_bits(rsa_dnskey(2048)) == 2048
    assert services.rsa_bits(rsa_dnskey(1024)) == 1024
    assert services.rsa_bits("!!") is None


def test_bind_key_files_never_read_private(ctx, tmp_path, monkeypatch):
    w(tmp_path, "etc/bind/named.conf", 'include "/etc/bind/named.conf.options";\n')
    w(tmp_path, "etc/bind/named.conf.options", 'options { directory "/var/cache/bind"; dnssec-validation auto; };\n')
    w(tmp_path, "var/lib/bind/Kexample.com.+013+12345.key",
      "; This is a key-signing key\nexample.com. 3600 IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0d==\n")
    w(tmp_path, "var/lib/bind/Kexample.com.+013+12345.private", "PrivateKey: FIXTURE-PRIVATE-0009\n")
    w(tmp_path, "var/lib/bind/Kold.example.+005+00042.key",
      "old.example. IN DNSKEY 256 3 5 %s\n" % rsa_dnskey(1024))
    read = []
    orig = services._read
    monkeypatch.setattr(services, "_read", lambda root, p, **kw: read.append(p) or orig(root, p, **kw))
    services.scan_bind(ctx, str(tmp_path))
    assert not any(p.endswith(".private") for p in read)
    ksk = one(ctx, "DNSSEC-Schluessel example.com KSK")
    assert ksk["algorithms"] == ["ECDSAP256SHA256"] and ksk["status"] == "vulnerable"
    assert ksk["path"] == "/var/lib/bind/Kexample.com.+013+12345.key"
    zsk = one(ctx, "DNSSEC-Schluessel old.example ZSK")
    assert zsk["status"] == "broken" and "RSA-1024" in zsk["algorithms"]
    val = one(ctx, "DNSSEC-Validierung (BIND)")
    assert val["ca_store"] and "RSASHA256" in val["algorithms"]
    assert "FIXTURE-PRIVATE-0009" not in all_output(ctx)


def test_bind_policy_rsasha1_is_broken_and_zone_attribution(ctx, tmp_path):
    w(tmp_path, "etc/named.conf", """
options { directory "/var/named"; dnssec-validation no; };
dnssec-policy "legacy" { keys { ksk lifetime unlimited algorithm rsasha1 2048; zsk lifetime P90D algorithm rsasha1 1024; }; };
dnssec-policy "modern" { keys { csk lifetime unlimited algorithm ed25519; }; };
zone "old.example" IN { type primary; file "old.db"; allow-update { none; }; dnssec-policy legacy; };
zone "new.example" { type primary; file "new.db"; dnssec-policy "modern"; };
zone "def.example" { type primary; dnssec-policy default; };
""")
    services.scan_bind(ctx, str(tmp_path))
    legacy = one(ctx, "DNSSEC-Richtlinie legacy")
    assert legacy["status"] == "broken" and "old.example" in legacy["details"]
    modern = one(ctx, "DNSSEC-Richtlinie modern")
    assert modern["algorithms"] == ["ED25519"] and "new.example" in modern["details"]
    default = one(ctx, "DNSSEC-Richtlinie default")
    assert default["algorithms"] == ["ECDSAP256SHA256"]
    assert "(options)" not in legacy["details"], "zone-level policy must not be attributed to options"
    assert not assets(ctx, prefix="DNSSEC-Validierung")      # dnssec-validation no


def test_unbound_root_anchor_is_p4_trust_anchor(ctx, tmp_path):
    w(tmp_path, "etc/unbound/unbound.conf", 'server:\n  verbosity: 1\ninclude: "/etc/unbound/unbound.conf.d/*.conf"\n')
    w(tmp_path, "etc/unbound/unbound.conf.d/root-auto-trust-anchor-file.conf",
      'server:\n    auto-trust-anchor-file: "/var/lib/unbound/root.key"\n')
    w(tmp_path, "usr/share/dns/root.key",     # /var/lib/unbound/root.key is created only when unbound starts
      ". 86400 IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\n")
    services.scan_unbound(ctx, str(tmp_path))
    val = one(ctx, "DNSSEC-Validierung (Unbound)")
    assert val["algorithms"] == ["RSASHA256"] and "aktiv" in val["details"] and "Vorlage" in val["details"]
    prioritize(ctx)
    assert val["priority"] == 4 and "Vertrauensanker" in val["priority_reason"]


def test_knot_and_resolved(ctx, tmp_path):
    w(tmp_path, "etc/knot/knot.conf", "policy:\n  - id: rsa\n    algorithm: rsasha256\n    ksk-size: 2048\n"
                                      "zone:\n  - domain: example.com\n    dnssec-signing: on\n")
    w(tmp_path, "etc/systemd/resolved.conf", "[Resolve]\nDNSSEC=no\n")
    services.scan_dnssec(ctx, str(tmp_path))
    knot = one(ctx, "DNSSEC-Richtlinie (Knot DNS)")
    assert knot["status"] == "vulnerable" and "RSA-2048" in knot["algorithms"]
    res = one(ctx, "DNSSEC-Validierung (systemd-resolved)")
    assert res["algorithms"] == [] and "unauthentisiert" in res["flags"][0]


# ------------------------------------------------------------------------ Kubernetes
APISERVER = """apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
spec:
  containers:
  - command:
    - kube-apiserver
    - --advertise-address=10.0.0.10
    - --tls-cert-file=/etc/kubernetes/pki/apiserver.crt
    - --tls-min-version=VersionTLS12
    - --tls-cipher-suites=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
%(enc)s    image: registry.k8s.io/kube-apiserver:v%(ver)s
%(env)s    name: kube-apiserver
"""
ENC_YAML = """apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
      - configmaps
    providers:
      - aescbc:
          keys:
            - name: key1
              secret: %s
      - identity: {}
""" % AES_KEY


def apiserver(tmp_path, ver="1.33.2", enc=True, godebug=None):
    env = "    env:\n    - name: GODEBUG\n      value: %s\n" % godebug if godebug else ""
    w(tmp_path, "etc/kubernetes/manifests/kube-apiserver.yaml", APISERVER % {
        "ver": ver, "env": env,
        "enc": "    - --encryption-provider-config=/etc/kubernetes/enc/enc.yaml\n" if enc else ""})
    w(tmp_path, "etc/kubernetes/enc/enc.yaml", ENC_YAML, 0o600)


def test_k8s_133_apiserver_hybrid_and_secret_encryption_without_key_leak(ctx, tmp_path):
    apiserver(tmp_path)
    w(tmp_path, "etc/kubernetes/manifests/etcd.yaml",
      "spec:\n  containers:\n  - command:\n    - etcd\n    - --cert-file=/etc/kubernetes/pki/etcd/server.crt\n"
      "    image: registry.k8s.io/etcd:3.5.16-0\n")
    services.scan_kubernetes(ctx, str(tmp_path), live=False)
    tls = one(ctx, "kube-apiserver TLS")
    assert tls["kex"][0] == "X25519MLKEM768" and tls["kex_status"] == "hybrid"
    assert "abgeleitet" in tls["extra"]["kex_source"]
    assert "TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384".replace("-", "_") in tls["suites"]
    enc = one(ctx, "etcd-Verschluesselung secrets, configmaps")
    assert enc["algorithms"] == ["AES-256-CBC"] and "Schluessel 256 Bit" in enc["details"]
    assert any("Padding-Oracle" in f for f in enc["flags"])
    etcd = one(ctx, "etcd TLS")
    assert etcd["extra"]["etcd_version"] == "3.5.16"
    out = all_output(ctx)
    assert AES_KEY not in out


def test_k8s_godebug_opt_out_removes_hybrid(ctx, tmp_path):
    apiserver(tmp_path, godebug="tlsmlkem=0")
    services.scan_kubernetes(ctx, str(tmp_path), live=False)
    tls = one(ctx, "kube-apiserver TLS")
    assert "X25519MLKEM768" not in tls["kex"] and tls["kex_status"] == "vulnerable"
    assert any("Harvest-now" in f for f in tls["flags"])


@pytest.mark.parametrize("ver,first,status", [("1.32.4", "X25519Kyber768Draft00", "hybrid"),
                                              ("1.31.0", "X25519", "vulnerable"),
                                              ("1.34.1", "X25519MLKEM768", "hybrid")])
def test_go_default_kex_table(ver, first, status):
    from pqcinv.classify import classify
    kex = services.go_default_kex(ver)
    assert kex[0] == first
    assert ("hybrid" if any(classify(k)["status"] == "hybrid" for k in kex) else "vulnerable") == status
    assert services.go_default_kex("") == []


def test_k8s_without_encryption_config_flags_plaintext_secrets(ctx, tmp_path):
    apiserver(tmp_path, ver="1.30.1", enc=False)
    services.scan_kubernetes(ctx, str(tmp_path), live=False)
    enc = one(ctx, "etcd-Verschluesselung secrets (kube-apiserver)")
    assert "unverschluesselt" in enc["flags"][0]
    assert one(ctx, "kube-apiserver TLS")["kex_status"] == "vulnerable"


def test_k3s_json_encryption_and_kubelet(ctx, tmp_path):
    w(tmp_path, "etc/rancher/k3s/config.yaml",
      'secrets-encryption: true\nkube-apiserver-arg:\n  - "tls-min-version=VersionTLS11"\n')
    w(tmp_path, "var/lib/rancher/k3s/server/cred/encryption-config.json", json.dumps({
        "kind": "EncryptionConfiguration", "apiVersion": "apiserver.config.k8s.io/v1",
        "resources": [{"resources": ["secrets"], "providers": [
            {"secretbox": {"keys": [{"name": "sb", "secret": AES_KEY}]}}, {"identity": {}}]}]}), 0o600)
    w(tmp_path, "var/lib/kubelet/config.yaml",
      "kind: KubeletConfiguration\ntlsMinVersion: VersionTLS12\ntlsCipherSuites:\n"
      "- TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384\n- TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256\n")
    services.scan_kubernetes(ctx, str(tmp_path), live=False)
    k3s = one(ctx, "k3s kube-apiserver TLS")
    assert any("TLS 1.0/1.1" in f for f in k3s["flags"])
    assert any("Version unbekannt" in f for f in k3s["flags"])
    enc = one(ctx, "etcd-Verschluesselung secrets (k3s)")
    assert enc["algorithms"] == ["secretbox"] and enc["status"] == "safe"
    kubelet = one(ctx, "kubelet TLS")
    assert kubelet["suites"] == ["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                                 "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"]
    assert AES_KEY not in all_output(ctx)


def test_encryption_config_parser_yaml_kms_and_identity_first():
    txt = ("resources:\n  - resources:\n      - secrets\n    providers:\n      - identity: {}\n"
           "      - kms:\n          apiVersion: v2\n          name: vault\n")
    (res, provs), = services.parse_encryption_config(txt)
    assert res == ["secrets"] and [p[0] for p in provs] == ["identity", "kms"] and provs[1][1] == "vault"


# -------------------------------------------------------------------------- Kerberos
def test_kdc_with_rc4_is_broken(ctx, tmp_path):
    w(tmp_path, "etc/krb5kdc/kdc.conf", "[realms]\n EXAMPLE.COM = {\n  master_key_type = aes256-cts\n"
                                        "  supported_enctypes = aes256-cts-hmac-sha1-96:normal arcfour-hmac:normal\n"
                                        "  pkinit_identity = FILE:/var/lib/krb5kdc/kdc.pem\n }\n")
    services.scan_kerberos(ctx, str(tmp_path), live=False)
    kdc = one(ctx, "Kerberos KDC")
    assert kdc["status"] == "broken" and "RC4" in kdc["flags"][0]
    assert any("PKINIT" in f for f in kdc["flags"])


def test_keytab_uses_klist_without_key_bytes(ctx, tmp_path, monkeypatch):
    w(tmp_path, "etc/krb5.keytab", "binary-fixture")
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        return ("Keytab name: FILE:/etc/krb5.keytab\nKVNO Principal\n---- ----\n"
                "   2 host/a.example.com@EXAMPLE.COM (aes256-cts-hmac-sha1-96) \n"
                "   2 host/a.example.com@EXAMPLE.COM (DEPRECATED:arcfour-hmac) \n")
    monkeypatch.setattr(ctx, "have", lambda t: t == "klist")
    monkeypatch.setattr(ctx, "run", fake_run)
    services.scan_kerberos(ctx, str(tmp_path), live=True)
    assert calls and calls[0][:3] == ["klist", "-k", "-e"]
    assert not any("-K" in c for call in calls for c in call)
    kt = one(ctx, "Kerberos-Keytab /etc/krb5.keytab")
    assert kt["status"] == "broken" and "arcfour-hmac: 1" in kt["details"]


# --------------------------------------------------------------------------- Postfix
def test_postfix_main_cf_fallback(ctx, tmp_path):
    w(tmp_path, "etc/postfix/main.cf", "smtpd_tls_cert_file = /etc/ssl/certs/mail.pem\n"
                                       "smtpd_tls_security_level = may\n"
                                       "smtpd_tls_mandatory_protocols = !SSLv2, !SSLv3\n"
                                       "tls_eecdh_auto_curves = X25519\n    prime256v1\n")
    configs.scan_postfix(ctx, str(tmp_path), live=False)
    pf = one(ctx, "Postfix SMTP-TLS")
    assert pf["kex"] == ["X25519", "prime256v1"] and pf["kex_status"] == "vulnerable"
    assert pf["extra"]["source"].startswith("main.cf")
    assert any("veraltete Protokolle" in f for f in pf["flags"])
    assert any("Standardwerte" in n for n in ctx.notes)


def test_postfix_effective_defaults_via_postconf(ctx, tmp_path, monkeypatch):
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        if cmd[:2] == ["postconf", "-n"]:
            return "myhostname = mx\n"
        return ("smtpd_tls_security_level = may\nsmtpd_tls_cert_file = /etc/ssl/certs/mail.pem\n"
                "smtpd_tls_mandatory_protocols = >=TLSv1.2\n"
                "tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1\ntls_ffdhe_auto_groups = ffdhe3072\n")
    monkeypatch.setattr(ctx, "have", lambda t: t == "postconf")
    monkeypatch.setattr(ctx, "run", fake_run)
    configs.scan_postfix(ctx, str(tmp_path), live=True)
    assert calls[1][0] == "postconf" and "tls_eecdh_auto_curves" in calls[1]
    pf = one(ctx, "Postfix SMTP-TLS")
    assert pf["kex"] == ["X25519MLKEM768", "X25519", "prime256v1", "ffdhe3072"]
    assert pf["kex_status"] == "hybrid"
    assert not any("veraltete Protokolle" in f for f in pf["flags"])


# --------------------------------------------------------------------------- Output
def test_redact_removes_password_lines():
    out = services.redact("[client]\npassword = abc\nuser=x\nreplication-password: zz\n")
    assert "abc" not in out and "zz" not in out and "user=x" in out


@pytest.mark.parametrize("text,secret", [
    ('key "tsig" { algorithm hmac-sha256; secret "c2VjcmV0MQ=="; };', "c2VjcmV0MQ=="),
    ('    secret "c2VjcmV0Mg==";', "c2VjcmV0Mg=="),
    ("token: K10abc::server:xyz", "K10abc"),
    ("agent-token: agt123", "agt123"),
    ("    - --token=tok5", "tok5"),
    ('    - "--etcd-password=pw6"', "pw6"),
    ("host=x user=y password=pw7  # inline", "pw7"),
    ("control-key-file: x\nserver-key-psk: psk8", "psk8"),
])
def test_redact_tsig_tokens_and_inline_secrets(text, secret):
    assert secret not in services.redact(text)


def test_redact_keeps_harmless_lines():
    t = "ssl_key_file = '/etc/x.key'\ndnssec-policy default;\nuser = bob\n"
    assert services.redact(t) == t


def test_bind_tsig_secret_not_in_raw(ctx, tmp_path):
    w(tmp_path, "etc/bind/named.conf", 'key "xfr" {\n  algorithm hmac-sha256;\n  secret "VFNJRy1maXh0dXJlLTAwMDk=";\n};\n'
                                      'options { dnssec-validation auto; };\n')
    services.scan_bind(ctx, str(tmp_path))
    assert "VFNJRy1maXh0dXJlLTAwMDk=" not in all_output(ctx)


def test_full_fixture_root_produces_valid_cbom(ctx, tmp_path):
    w(tmp_path, "etc/postgresql/16/main/postgresql.conf", "ssl = on\n")
    w(tmp_path, "etc/my.cnf", "[mysqld]\ntls_kex = X25519MLKEM768\n")
    w(tmp_path, "var/lib/bind/Kexample.org.+015+00001.key", "example.org. IN DNSKEY 257 3 15 AAAA\n")
    apiserver(tmp_path)
    w(tmp_path, "etc/krb5kdc/kdc.conf", "supported_enctypes = aes256-cts-hmac-sha384-192:normal\n")
    services.scan_services(ctx, str(tmp_path), live=False)
    assert not [n for n in ctx.notes if "fehlgeschlagen" in n], ctx.notes
    text = all_output(ctx)
    assert AES_KEY not in text
    bom = json.load(open(os.path.join(ctx.out, "cbom.cdx.json")))
    names = {c["name"] for c in bom["components"]}
    assert {"etcd-Verschluesselung secrets, configmaps (kube-apiserver)", "MySQL TLS (/etc/my.cnf)"} <= names
    v = pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion
    err = v.JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom, default=sorted))
    assert err is None, str(err)[:2000]


@pytest.mark.parametrize("spec,old", [("!SSLv2, !SSLv3", ["TLSv1", "TLSv1.1"]), (">=TLSv1.2", []),
                                      (">=TLSv1", ["TLSv1", "TLSv1.1"]), ("TLSv1.2 TLSv1.3", []),
                                      ("!SSLv2, !SSLv3, !TLSv1, !TLSv1.1", []), ("", [])])
def test_postfix_old_protocols(spec, old):
    assert configs.postfix_old_protocols(spec) == old


# ------------------------------------------------------- review gate regressions (0009)
@pytest.mark.parametrize("text,secret", [
    ('datastore-endpoint: "mysql://k3s:DbPw0009@tcp(db:3306)/k3s"', "DbPw0009"),
    ("    env:\n    - name: DB_PASSWORD\n      value: EnvVal0009\n", "EnvVal0009"),
    ("secret: |\n  BlockLine0009\n  BlockLine2\nother: x\n", "BlockLine0009"),
    ("masterauth Mauth0009", "Mauth0009"),
    ("PrivateKey = WgPriv0009", "WgPriv0009"),
    ("--client-key-data=KeyData0009", "KeyData0009"),
    ("apikey: Api0009", "Api0009"),
    ("smtp_sasl_password_maps = static:user:Static0009", "Static0009"),
])
def test_redact_review_findings(text, secret):
    out = services.redact(text)
    assert secret not in out
    assert "other: x" in services.redact("secret: |\n  a\nother: x\n")


def test_pg_hba_file_pointing_elsewhere_is_not_copied(ctx, tmp_path):
    shadow = w(tmp_path, "etc/shadow", "root:$6$SHADOWHASHLEAK0009:19000:0:99999:7:::\n")
    w(tmp_path, "var/lib/pgsql/data/PG_VERSION", "16")
    w(tmp_path, "var/lib/pgsql/data/postgresql.conf", "ssl = on\nhba_file = '/etc/shadow'\n")
    services.scan_postgresql(ctx, str(tmp_path), live=False)
    assert shadow.exists() and "SHADOWHASHLEAK0009" not in all_output(ctx)


def test_fifo_and_device_are_not_read(ctx, tmp_path):
    d = tmp_path / "var/lib/bind"
    d.mkdir(parents=True)
    os.mkfifo(str(d / "Kfifo.example.+013+11111.key"))
    os.symlink("/dev/zero", str(d / "Kzero.example.+013+22222.key"))
    services.scan_bind(ctx, str(tmp_path))          # must return, not block or exhaust memory
    assert services.read_regular(str(d / "Kzero.example.+013+22222.key")) is None


def test_knot_tsig_algorithms_are_not_dnssec(ctx, tmp_path):
    w(tmp_path, "etc/knot/knot.conf", "key:\n  - id: xfr\n    algorithm: hmac-sha256\n    secret: S0009==\n")
    services.scan_knot(ctx, str(tmp_path))
    assert not assets(ctx)
    assert "S0009" not in all_output(ctx)


def test_mysql_ssl_zero_on_network_is_broken(ctx, tmp_path):
    w(tmp_path, "etc/my.cnf", "[mysqld]\nssl = 0\n")
    services.scan_mysql(ctx, str(tmp_path), live=False)
    assert one(ctx, "MySQL TLS")["status"] == "broken"


@pytest.mark.parametrize("line,ssl,status", [("hostssl all all all password", "on", "legacy"),
                                             ("host all all all password", "on", "broken"),
                                             ("host all all all password", "off", "broken"),
                                             ("local all all password", "off", "legacy")])
def test_pg_cleartext_password_status(ctx, tmp_path, line, ssl, status):
    w(tmp_path, "var/lib/postgresql/data/PG_VERSION", "16")
    w(tmp_path, "var/lib/postgresql/data/postgresql.conf", "ssl = %s\nlisten_addresses = '*'\n" % ssl)
    w(tmp_path, "var/lib/postgresql/data/pg_hba.conf", line + "\n")
    services.scan_postgresql(ctx, str(tmp_path), live=False)
    assert one(ctx, "PostgreSQL 16 Authentisierung")["status"] == status


def test_bind_and_resolved_anchors_are_p4(ctx, tmp_path):
    w(tmp_path, "etc/bind/named.conf", "options { dnssec-validation auto; };\n")
    w(tmp_path, "etc/systemd/resolved.conf", "[Resolve]\nDNSSEC=yes\n")
    services.scan_dnssec(ctx, str(tmp_path))
    prioritize(ctx)
    for name in ("DNSSEC-Validierung (BIND)", "DNSSEC-Validierung (systemd-resolved)"):
        assert one(ctx, name)["priority"] == 4


# ------------------------------------------------- correctness review regressions (0009)
def test_encryption_identity_first_with_comment_and_flow_resources():
    txt = ('resources:\n  - resources: ["secrets", "configmaps"]\n    providers:\n'
           '      - identity: {} # REMOVE after rotation\n      - aescbc:\n          keys:\n'
           '            - name: k1\n              secret: %s\n' % AES_KEY)
    (res, provs), = services.parse_encryption_config(txt)
    assert res == ["secrets", "configmaps"] and provs[0][0] == "identity"


@pytest.mark.parametrize("ver,pwenc,expect_md5", [("", "", True), ("9.6", "", True), ("16", "", False),
                                                  ("16", "md5", True)])
def test_pg_md5_method_depends_on_scram_support(ctx, tmp_path, ver, pwenc, expect_md5):
    if ver:
        w(tmp_path, "var/lib/pgsql/data/PG_VERSION", ver)
    w(tmp_path, "var/lib/pgsql/data/postgresql.conf",
      "ssl = on\n" + ("password_encryption = %s\n" % pwenc if pwenc else ""))
    w(tmp_path, "var/lib/pgsql/data/pg_hba.conf", "hostssl all all 0.0.0.0/0 md5\n")
    services.scan_postgresql(ctx, str(tmp_path), live=False)
    auth = assets(ctx, prefix="PostgreSQL")[-1]
    assert ("MD5" in auth["algorithms"]) == expect_md5


@pytest.mark.parametrize("line,status", [("host all all 0.0.0.0/0 trust", "broken"),
                                         ("host all all 127.0.0.1/32 trust", "safe"),
                                         ("host all all 0.0.0.0/0 ldap ldapserver=x", "broken"),
                                         ("hostssl all all 0.0.0.0/0 pam", "legacy")])
def test_pg_network_methods(ctx, tmp_path, line, status):
    w(tmp_path, "var/lib/postgresql/data/PG_VERSION", "16")
    w(tmp_path, "var/lib/postgresql/data/postgresql.conf", "ssl = on\n")
    w(tmp_path, "var/lib/postgresql/data/pg_hba.conf", line + "\n")
    services.scan_postgresql(ctx, str(tmp_path), live=False)
    assert one(ctx, "PostgreSQL 16 Authentisierung")["status"] == status


def test_pg12_default_min_tls_and_invalid_hybrid_curve(ctx, tmp_path):
    w(tmp_path, "var/lib/pgsql/12/data/PG_VERSION", "12")
    w(tmp_path, "var/lib/pgsql/12/data/postgresql.conf", "ssl = on\nssl_ecdh_curve = 'X25519MLKEM768'\n")
    services.scan_postgresql(ctx, str(tmp_path), live=False)
    tls = one(ctx, "PostgreSQL 12 TLS")
    assert tls["kex_status"] != "hybrid" and any("ungueltig" in f for f in tls["flags"])
    assert any("TLS 1.0/1.1" in f for f in tls["flags"])


def test_mysql_last_ssl_option_wins_and_client_server_section(ctx, tmp_path):
    w(tmp_path, "etc/my.cnf", "[mysqld]\nskip-ssl\n[client-server]\nssl = ON\ntls_kex = X25519MLKEM768\n")
    services.scan_mysql(ctx, str(tmp_path), live=False)
    tls = one(ctx, "MySQL TLS")
    assert tls["status"] != "broken" and tls["kex_status"] == "hybrid"


def test_mariadb_without_cert_is_flagged(ctx, tmp_path):
    w(tmp_path, "etc/mysql/my.cnf", "!includedir /etc/mysql/mariadb.conf.d/\n")
    w(tmp_path, "etc/mysql/mariadb.conf.d/50-server.cnf", "[mysqld]\nbind-address = 0.0.0.0\n")
    services.scan_mysql(ctx, str(tmp_path), live=False)
    assert any("kein ssl_cert" in f for f in one(ctx, "MariaDB TLS")["flags"])


def test_bind_numeric_policy_quoted_slashes_and_tsig_keyfile(ctx, tmp_path):
    w(tmp_path, "etc/named.conf", 'dnssec-policy "num" { keys { ksk lifetime unlimited algorithm 8 2048; '
                                  'zsk lifetime P90D algorithm 8 1024; }; };\n'
                                  'trust-anchors { . initial-key 257 3 8 "AwE//AAB"; }; // comment\n'
                                  'options { dnssec-validation yes; };\n'
                                  'dnssec-policy "insecure";\n')
    w(tmp_path, "var/named/Kxfr.+165+00001.key", "xfr. IN KEY 512 3 165 abc=\n")
    services.scan_bind(ctx, str(tmp_path))
    pol = one(ctx, "DNSSEC-Richtlinie num")
    assert "RSASHA256" in pol["algorithms"] and pol["status"] == "broken"     # RSA-1024 ZSK
    assert "konfiguriert" in one(ctx, "DNSSEC-Validierung (BIND)")["details"]
    assert not assets(ctx, prefix="DNSSEC-Schluessel xfr")
    assert not assets(ctx, prefix="DNSSEC-Richtlinie insecure")


def test_resolved_empty_reset(ctx, tmp_path):
    w(tmp_path, "etc/systemd/resolved.conf", "[Resolve]\nDNSSEC=\nDNSOverTLS=yes\n")
    services.scan_resolved(ctx, str(tmp_path))
    assert "DNSOverTLS" not in one(ctx, "DNSSEC-Validierung")["details"]


def test_yaml_flow_list_keeps_quoted_commas_and_strips_comments():
    assert services._yaml_list('kube-apiserver-arg: ["tls-cipher-suites=A,B", "x=1"]\n',
                               "kube-apiserver-arg") == ["tls-cipher-suites=A,B", "x=1"]
    assert services._yaml_list("k:\n  - tls-min-version=VersionTLS10 # old\n", "k") == ["tls-min-version=VersionTLS10"]


@pytest.mark.parametrize("spec,old", [("<=TLSv1.1", ["SSLv3", "TLSv1", "TLSv1.1"]), (">=TLSv1.1", ["TLSv1.1"])])
def test_postfix_bounds(spec, old):
    assert configs.postfix_old_protocols(spec) == old


def test_postfix_opportunistic_protocols_checked(ctx, tmp_path):
    w(tmp_path, "etc/postfix/main.cf", "smtpd_tls_security_level = may\nsmtpd_tls_cert_file = /x.pem\n"
                                       "smtpd_tls_mandatory_protocols = >=TLSv1.2\nsmtpd_tls_protocols = >=TLSv1\n")
    configs.scan_postfix(ctx, str(tmp_path), live=False)
    assert any("smtpd_tls_protocols" in f for f in one(ctx, "Postfix")["flags"])
