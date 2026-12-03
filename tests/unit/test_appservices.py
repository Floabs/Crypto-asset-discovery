"""Change 0011: Dovecot, Exim, OpenLDAP (slapd + ldap.conf), Redis/Valkey and MongoDB on fixture trees."""
import base64
import json
import os

import pytest

from pqcinv.classify import classify
from pqcinv.scanners import appservices as aps

ROOTPW = "Fixture-RootPw-0011"
REDIS_PW = "Fixture-Redis-Pw-0011"
ACL_PW = "Fixture-Acl-Pw-0011"
ACL_HASH = "a" * 64
MASTER_PW = "Fixture-Master-0011"
DOVECOT_DB_PW = "Fixture-Dovecot-Db-0011"


def w(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def one(ctx, prefix):
    hits = [a for a in ctx.inv.assets if a["name"].startswith(prefix)]
    assert len(hits) == 1, [a["name"] for a in ctx.inv.assets]
    return hits[0]


def none(ctx, prefix):
    assert not [a for a in ctx.inv.assets if a["name"].startswith(prefix)], [a["name"] for a in ctx.inv.assets]


def raw_text(ctx):
    txt = ""
    for dp, _, fns in os.walk(ctx.out):
        for fn in fns:
            with open(os.path.join(dp, fn), errors="replace") as f:
                txt += f.read()
    return txt


# ------------------------------------------------------------------------ classifier
@pytest.mark.parametrize("scheme,status", [
    ("{SSHA}", "broken"), ("{SHA}", "broken"), ("{SMD5}", "broken"), ("{MD5}", "broken"),
    ("{CLEARTEXT}", "broken"), ("{PLAIN}", "broken"), ("{SSHA512}", "legacy"), ("{SHA256}", "legacy"),
    ("{BLF-CRYPT}", "safe"), ("{SHA512-CRYPT}", "safe"), ("{ARGON2ID}", "safe"), ("{PBKDF2}", "safe"),
    ("{PLAIN-MD5}", "broken"), ("CRAM-MD5", "broken"),
])
def test_password_scheme_classification(scheme, status):
    assert classify(scheme)["status"] == status


def test_brace_rules_do_not_change_plain_hash_names():
    assert classify("SHA256")["status"] == "safe" and classify("SHA512")["status"] == "safe"
    assert classify("PLAIN") is None and classify("{CRYPT}") is None


# --------------------------------------------------------------------------- Dovecot
def test_dovecot_23_defaults_with_includes(ctx, tmp_path):
    w(tmp_path, "etc/dovecot/dovecot.conf", "protocols = imap pop3\n!include conf.d/*.conf\n"
      "!include_try local.conf\n")
    w(tmp_path, "etc/dovecot/conf.d/10-ssl.conf", "ssl = required\nssl_cert = </etc/dovecot/private/d.pem\n"
      "ssl_key = </etc/dovecot/private/d.key\nssl_curve_list = X25519MLKEM768:X25519\n")
    w(tmp_path, "etc/dovecot/conf.d/10-auth.conf", "auth_mechanisms = plain login\n"
      "passdb {\n  driver = passwd-file\n  args = scheme=SHA512-CRYPT /etc/dovecot/users\n}\n")
    aps.scan_dovecot(ctx, str(tmp_path), live=False)
    tls = one(ctx, "Dovecot TLS")
    assert tls["path"] == "/etc/dovecot/dovecot.conf"
    assert tls["kex_status"] == "hybrid" and tls["extra"]["ssl_curve_list"] == "X25519MLKEM768:X25519"
    assert not any("TLS 1.0" in f for f in tls["flags"])          # ssl_min_protocol default TLSv1.2
    auth = one(ctx, "Dovecot Authentisierung")
    assert auth["status"] == "safe" and auth["algorithms"] == ["{SHA512-CRYPT}"]
    assert not any("Klartext-Anmeldung" in f for f in auth["flags"])


def test_dovecot_ssl_no_with_cleartext_auth_is_broken(ctx, tmp_path):
    w(tmp_path, "etc/dovecot/dovecot.conf", "ssl = no\ndisable_plaintext_auth = no\nauth_mechanisms = plain cram-md5\n"
      "ssl_min_protocol = TLSv1\n")
    w(tmp_path, "etc/dovecot/dovecot-sql.conf.ext",
      "connect = host=db dbname=mail user=dovecot password=%s\ndefault_pass_scheme = MD5-CRYPT\n" % DOVECOT_DB_PW)
    aps.scan_dovecot(ctx, str(tmp_path), live=False)
    tls = one(ctx, "Dovecot TLS")
    assert tls["status"] == "broken" and tls["flags"][0].startswith("TLS deaktiviert (ssl = no)")
    auth = one(ctx, "Dovecot Authentisierung")
    assert auth["status"] == "broken"
    assert {"MD5", "md5crypt"} <= {classify(a)["name"] for a in auth["algorithms"]}
    assert DOVECOT_DB_PW not in raw_text(ctx)                     # .conf.ext is never copied


def test_dovecot_24_names_and_local_listener(ctx, tmp_path):
    w(tmp_path, "etc/dovecot/dovecot.conf", "dovecot_config_version = 2.4.0\nlisten = 127.0.0.1, ::1\n"
      "ssl = no\nauth_allow_cleartext = yes\nssl_server_cert_file = /etc/ssl/d.pem\n")
    aps.scan_dovecot(ctx, str(tmp_path), live=False)
    tls = one(ctx, "Dovecot TLS")
    assert tls["status"] != "broken" and tls["flags"][0] == "TLS deaktiviert, nur lokale Verbindungen"
    assert tls["extra"]["version"] == "2.4"
    auth = one(ctx, "Dovecot Authentisierung")
    assert auth["status"] != "broken"                               # nur lokal erreichbar
    assert any("auth_allow_cleartext = yes" in f for f in auth["flags"])


# ------------------------------------------------------------------------------ Exim
EXIM_DEBIAN = """\
MAIN_TLS_ENABLE = yes
.ifdef MAIN_TLS_ENABLE
.ifndef MAIN_TLS_ADVERTISE_HOSTS
MAIN_TLS_ADVERTISE_HOSTS = *
.endif
tls_advertise_hosts = MAIN_TLS_ADVERTISE_HOSTS
tls_certificate = /etc/exim4/exim.crt
tls_privatekey = /etc/exim4/exim.key
.else
tls_advertise_hosts =
.endif
tls_eccurve = X25519MLKEM768 : X25519
local_interfaces = <; 0.0.0.0 ; ::
begin acl
acl_check_rcpt:
  accept
begin authenticators
plain_server:
  driver = plaintext
  public_name = PLAIN
  server_condition = "${if crypteq{$auth3}{${extract{1}{:}{${lookup{$auth2}lsearch{/etc/exim4/passwd}{$value}{*:*}}}}}}"
  server_advertise_condition = ${if eq{$tls_in_cipher}{}{false}{true}}
cram:
  driver = cram_md5
  public_name = CRAM-MD5
  server_secret = ${lookup{$auth1}lsearch{/etc/exim4/passwd}}
"""


def test_exim_macros_tls_and_cram_md5(ctx, tmp_path):
    w(tmp_path, "var/lib/exim4/config.autogenerated", EXIM_DEBIAN)
    aps.scan_exim(ctx, str(tmp_path), live=False)
    tls = one(ctx, "Exim SMTP-TLS")
    assert tls["path"] == "/var/lib/exim4/config.autogenerated"
    assert tls["kex"] == ["X25519MLKEM768", "X25519"] and tls["kex_status"] == "hybrid"
    assert tls["extra"]["tls_advertise_hosts"] == "*" and "tls_privatekey" not in tls["extra"]
    auth = one(ctx, "Exim SMTP-AUTH")
    assert auth["status"] == "broken" and auth["algorithms"] == ["CRAM-MD5"]
    assert not any("PLAIN auch ohne TLS" in f for f in auth["flags"])


def test_exim_ifdef_else_without_tls_and_plain_auth_without_condition(ctx, tmp_path):
    w(tmp_path, "etc/exim/exim.conf", EXIM_DEBIAN.replace("MAIN_TLS_ENABLE = yes\n", "")
      .replace("tls_eccurve = X25519MLKEM768 : X25519\n", "")
      .replace("  server_advertise_condition = ${if eq{$tls_in_cipher}{}{false}{true}}\n", ""))
    aps.scan_exim(ctx, str(tmp_path), live=False)
    tls = one(ctx, "Exim SMTP-TLS")
    assert any("tls_advertise_hosts leer" in f for f in tls["flags"]) and tls["kex"] == []
    auth = one(ctx, "Exim SMTP-AUTH")
    assert auth["status"] == "broken" and auth["flags"][0].startswith("AUTH PLAIN auch ohne TLS")
    assert len(auth["flags"]) == len(set(auth["flags"]))


def test_exim_default_without_certificate_and_local_interfaces_with_port(ctx, tmp_path):
    w(tmp_path, "etc/exim.conf", "local_interfaces = <; 127.0.0.1.25 ; ::1.25\nbegin routers\n")
    aps.scan_exim(ctx, str(tmp_path), live=False)
    tls = one(ctx, "Exim SMTP-TLS")
    assert any("tls_certificate nicht gesetzt" in f for f in tls["flags"])
    assert tls["extra"]["tls_library"] == "unbekannt"
    none(ctx, "Exim SMTP-AUTH")


def test_exim_preprocess_nested_ifdef():
    lines, macros = aps.exim_preprocess("A = 1\n.ifdef A\n.ifdef B\nx = 1\n.else\nx = 2\n.endif\n.endif\n"
                                        ".ifndef A\ny = 3\n.endif\nlong = a \\\n  b\n")
    assert lines == ["x = 2", "long = a b"] and macros == {"A": "1"}


# --------------------------------------------------------------------------- OpenLDAP
def ldif(rootpw_scheme="{SSHA}", extra=""):
    pw = base64.b64encode((rootpw_scheme + ROOTPW).encode()).decode()
    return ("dn: olcDatabase={1}mdb,cn=config\nobjectClass: olcMdbConfig\nolcSuffix: dc=example,dc=org\n"
            "olcRootPW:: %s\n%s" % (pw, extra))


def test_slapd_ldif_tls_and_default_password_hash(ctx, tmp_path):
    w(tmp_path, "etc/ldap/slapd.d/cn=config.ldif",
      "dn: cn=config\nolcTLSCertificateFile: /etc/ldap/tls/cert.pem\nolcTLSCertificateKeyFile: /etc/ldap/tls/k\n"
      " ey.pem\nolcTLSProtocolMin: 3.1\nolcTLSECName: X25519MLKEM768:X25519\nolcSecurity: tls=1\n")
    w(tmp_path, "etc/ldap/slapd.d/cn=config/olcDatabase={1}mdb.ldif", ldif())
    w(tmp_path, "etc/default/slapd", 'SLAPD_SERVICES="ldap:/// ldapi:///"\n')
    aps.scan_openldap(ctx, str(tmp_path), live=False)
    tls = one(ctx, "OpenLDAP slapd TLS")
    assert tls["path"] == "/etc/ldap/slapd.d" and tls["kex_status"] == "hybrid"
    assert any("TLSProtocolMin 3.1 erlaubt TLS 1.0" == f for f in tls["flags"])
    assert not any("security tls=" in f for f in tls["flags"])
    pw = one(ctx, "OpenLDAP Passwortspeicherung")
    assert pw["status"] == "broken" and pw["algorithms"] == ["{SSHA}"]
    assert any("OpenLDAP-Standard {SSHA}" in f for f in pw["flags"])
    assert "rootpw: {SSHA}" in pw["details"]
    assert ROOTPW not in raw_text(ctx) and ROOTPW not in json.dumps(ctx.inv.assets)


def test_slapd_conf_without_tls_on_network_is_broken_and_rootpw_redacted(ctx, tmp_path):
    w(tmp_path, "etc/openldap/slapd.conf", "include /etc/openldap/schema/core.schema\n"
      "password-hash {ARGON2}\ndatabase mdb\nrootpw %s\n" % ROOTPW)
    aps.scan_openldap(ctx, str(tmp_path), live=False)
    tls = one(ctx, "OpenLDAP slapd TLS")
    assert tls["status"] == "broken" and tls["flags"][0].startswith("TLS nicht konfiguriert")
    pw = one(ctx, "OpenLDAP Passwortspeicherung")
    assert pw["status"] == "broken"                                   # rootpw im Klartext
    assert any("rootpw im Klartext" in f for f in pw["flags"]) and "Argon2" in [
        classify(a)["name"] for a in pw["algorithms"]]
    assert ROOTPW not in raw_text(ctx)


def test_ldap_client_reqcert_never_is_broken(ctx, tmp_path):
    w(tmp_path, "etc/ldap/ldap.conf", "BASE dc=example,dc=org\nURI ldap://ldap.example.org\n"
      "TLS_REQCERT never\nTLS_PROTOCOL_MIN 3.3\n")
    aps.scan_openldap(ctx, str(tmp_path), live=False)
    cl = one(ctx, "OpenLDAP-Client")
    assert cl["status"] == "broken" and cl["flags"][0].startswith("TLS_REQCERT never")
    assert any("URI ldap://" in f for f in cl["flags"])
    none(ctx, "OpenLDAP slapd")


def test_ldap_client_without_tls_settings_is_ignored(ctx, tmp_path):
    w(tmp_path, "etc/ldap/ldap.conf", "#BASE dc=example\nSIZELIMIT 12\n")
    aps.scan_openldap(ctx, str(tmp_path), live=False)
    none(ctx, "OpenLDAP")


def test_ldif_records_folding_and_base64():
    recs = aps.ldif_records("dn: cn=x\nattr: ab\n cd\npw:: %s\n# c\n" % base64.b64encode(b"{SSHA}x").decode())
    assert recs == [("dn", "cn=x"), ("attr", "abcd"), ("pw", "{SSHA}x")]
    assert aps._pw_scheme("{ssha}abc") == "{SSHA}" and aps._pw_scheme("geheim") == "{CLEARTEXT}"


# ------------------------------------------------------------------------ Redis/Valkey
def test_redis_network_without_tls_is_broken_and_secrets_never_copied(ctx, tmp_path):
    w(tmp_path, "etc/redis/redis.conf", "bind 0.0.0.0\nport 6379\nrequirepass %s\nmasterauth %s\n"
      "include /etc/redis/users.conf\n" % (REDIS_PW, MASTER_PW))
    w(tmp_path, "etc/redis/users.conf", "user app on >%s ~* +@all\nuser ro on #%s ~* +@read\n" % (ACL_PW, ACL_HASH))
    aps.scan_redis(ctx, str(tmp_path), live=False)
    tls = one(ctx, "Redis TLS")
    assert tls["status"] == "broken" and tls["flags"][0].startswith("TLS deaktiviert (tls-port 0)")
    auth = one(ctx, "Redis Authentisierung")
    assert auth["status"] == "broken" and "ACL-Benutzer: 2" in auth["details"]   # Klartext wie rootpw
    assert auth["algorithms"] == ["{CLEARTEXT}", "{SHA256}"]
    assert any("Klartext" in f for f in auth["flags"]) and any("SHA-256" in f for f in auth["flags"])
    text = raw_text(ctx)
    for secret in (REDIS_PW, MASTER_PW, ACL_PW, ACL_HASH):
        assert secret not in text and secret not in json.dumps(ctx.inv.assets)
    assert "user app on [entfernt]" in text


def test_valkey_tls_only_and_packaged_local_default(ctx, tmp_path):
    w(tmp_path, "etc/valkey/valkey.conf", "bind 127.0.0.1 -::1\nport 0\ntls-port 6379\n"
      "tls-cert-file /etc/valkey/v.crt\ntls-key-file /etc/valkey/v.key\ntls-protocols \"TLSv1.1 TLSv1.2\"\n"
      "tls-replication yes\n")
    w(tmp_path, "etc/redis/redis.conf", "bind 127.0.0.1 -::1\nport 6379\n")
    aps.scan_redis(ctx, str(tmp_path), live=False)
    v = one(ctx, "Valkey TLS")
    assert v["status"] != "broken" and any("TLS 1.0/1.1" in f for f in v["flags"])
    assert not any("Klartext-Port" in f for f in v["flags"]) and "tls-key-file" not in v["extra"]
    r = one(ctx, "Redis TLS")
    assert r["status"] != "broken" and r["flags"][0] == "TLS deaktiviert, nur lokale Verbindungen"
    auth = one(ctx, "Redis Authentisierung")
    assert auth["status"] == "unknown" and any("keine Authentisierung" in f for f in auth["flags"])


# ------------------------------------------------------------------------------ MongoDB
def test_mongodb_require_tls_and_default_mechanisms(ctx, tmp_path):
    w(tmp_path, "etc/mongod.conf", "net:\n  port: 27017\n  bindIp: 0.0.0.0\n  tls:\n    mode: requireTLS\n"
      "    certificateKeyFile: /etc/ssl/mongodb.pem\n    certificateKeyFilePassword: Fixture-Mongo-0011\n"
      "security:\n  authorization: enabled\n")
    aps.scan_mongodb(ctx, str(tmp_path), live=False)
    tls = one(ctx, "MongoDB TLS")
    assert tls["status"] != "broken" and tls["extra"]["net.tls.mode"] == "requireTLS"
    assert not any("Password" in k for k in tls["extra"])
    auth = one(ctx, "MongoDB Authentisierung")
    assert auth["status"] == "legacy" and sorted(auth["algorithms"]) == ["SCRAM-SHA-1", "SCRAM-SHA-256"]
    assert "Fixture-Mongo-0011" not in raw_text(ctx)


def test_mongodb_no_tls_no_auth_on_network_is_broken(ctx, tmp_path):
    w(tmp_path, "etc/mongod.conf", "net:\n  bindIpAll: true\nsetParameter:\n"
      "  authenticationMechanisms: SCRAM-SHA-256\n")
    aps.scan_mongodb(ctx, str(tmp_path), live=False)
    tls = one(ctx, "MongoDB TLS")
    assert tls["status"] == "broken" and "allen Schnittstellen" in tls["flags"][0]
    auth = one(ctx, "MongoDB Authentisierung")
    assert auth["status"] == "broken" and auth["algorithms"] == ["SCRAM-SHA-256"]


def test_mongodb_legacy_ini_is_noted(ctx, tmp_path):
    w(tmp_path, "etc/mongodb.conf", "bind_ip = 127.0.0.1\nport = 27017\n")
    aps.scan_mongodb(ctx, str(tmp_path), live=False)
    none(ctx, "MongoDB")
    assert any("keine YAML-Konfiguration" in n for n in ctx.notes)


def test_yaml_paths():
    y = aps.parse_yaml_paths("a:\n  b: 1   # c\n  c:\n    d: 'x'\ne: [1, 2]\n")
    assert y == {"a.b": "1", "a.c.d": "x", "e": "[1, 2]"}


# ------------------------------------------------------------------------------- all
def test_all_services_end_to_end_cbom_valid(ctx, tmp_path):
    from pqcinv.output import build_cbom, prioritize
    w(tmp_path, "etc/dovecot/dovecot.conf", "ssl = required\n")
    w(tmp_path, "etc/exim4/exim4.conf", "tls_certificate = /etc/exim4/c.pem\n")
    w(tmp_path, "etc/openldap/slapd.conf", "TLSCertificateFile /etc/openldap/c.pem\n")
    w(tmp_path, "etc/redis.conf", "port 6379\n")
    w(tmp_path, "etc/mongod.conf", "net:\n  bindIp: 127.0.0.1\n")
    aps.scan_appservices(ctx, str(tmp_path), live=False)
    assert not [n for n in ctx.notes if "fehlgeschlagen" in n], ctx.notes
    services = {a["service"] for a in ctx.inv.assets}
    assert {"Dovecot", "Exim", "OpenLDAP", "Redis", "MongoDB"} <= services
    prioritize(ctx)
    bom = build_cbom(ctx)
    v = pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion
    err = v.JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom, default=sorted))
    assert err is None, str(err)[:2000]


# ------------------------------------------------------------- review gate (0011) regressions
EXIM_DEBIAN_CLIENT = """\
local_interfaces = 127.0.0.1 : ::::1
hide mysql_servers = localhost/exim/exim/MYSQLSECRET0011
begin authenticators
cram_md5:
  driver = cram_md5
  public_name = CRAM-MD5
  client_name = ${extract{1}{:}{${lookup{$host}nwildlsearch{CONFDIR/passwd.client}{$value}fail}}}
  client_secret = CLIENTSECRET0011
plain:
  driver = plaintext
  public_name = PLAIN
  client_send = : ph10 : CLIENTSEND0011
"""


def test_exim_client_only_authenticators_and_secrets(ctx, tmp_path):
    w(tmp_path, "var/lib/exim4/config.autogenerated", EXIM_DEBIAN_CLIENT)
    aps.scan_exim(ctx, str(tmp_path), live=False)
    none(ctx, "Exim SMTP-AUTH")                       # Debian smarthost client authenticators
    text = raw_text(ctx)
    for secret in ("MYSQLSECRET0011", "CLIENTSECRET0011", "CLIENTSEND0011"):
        assert secret not in text


def test_exim_server_condition_redacted_and_auth_advertise_tls(ctx, tmp_path):
    w(tmp_path, "etc/exim/exim.conf", "local_interfaces = 0.0.0.0\n"
      "auth_advertise_hosts = ${if eq{$tls_in_cipher}{}{}{*}}\nbegin authenticators\nplain:\n"
      "  driver = plaintext\n  public_name = PLAIN\n"
      "  server_condition = ${if and {{eq{$auth2}{ph10}}{eq{$auth3}{AUTHSECRET0011}}}}\n")
    aps.scan_exim(ctx, str(tmp_path), live=False)
    assert one(ctx, "Exim SMTP-AUTH")["status"] != "broken"
    assert "AUTHSECRET0011" not in raw_text(ctx)


def test_exim_list_separator():
    assert aps.exim_list("127.0.0.1 : ::::1") == ["127.0.0.1", "::1"]
    assert aps.exim_list("<; 127.0.0.1 ; ::1") == ["127.0.0.1", "::1"]


def test_exim_colon_list_local_only_is_not_broken(ctx, tmp_path):
    w(tmp_path, "etc/exim/exim.conf", "local_interfaces = 127.0.0.1 : ::::1\nbegin authenticators\nplain:\n"
      "  driver = plaintext\n  public_name = PLAIN\n  server_condition = yes\n")
    aps.scan_exim(ctx, str(tmp_path), live=False)
    assert one(ctx, "Exim SMTP-AUTH")["status"] != "broken"


def test_dovecot_required_quoted_values_and_included_ext_not_copied(ctx, tmp_path):
    w(tmp_path, "etc/dovecot/dovecot.conf", 'ssl = "required"\ndisable_plaintext_auth = no\n'
      "!include conf.d/*.conf\n")
    w(tmp_path, "etc/dovecot/conf.d/10-auth.conf", "!include auth-static.conf.ext\n")
    w(tmp_path, "etc/dovecot/conf.d/auth-static.conf.ext",
      "passdb {\n  driver = static\n  args = password=STATICPW0011\n}\n")
    aps.scan_dovecot(ctx, str(tmp_path), live=False)
    assert one(ctx, "Dovecot TLS")["extra"]["ssl"] == "required"
    assert one(ctx, "Dovecot Authentisierung")["status"] != "broken"
    assert "STATICPW0011" not in raw_text(ctx)
    ctx.inv.assets.clear()
    ctx.inv._keys.clear()
    w(tmp_path, "etc/dovecot/dovecot.conf", 'ssl = "no"\n')
    aps.scan_dovecot(ctx, str(tmp_path), live=False)
    assert one(ctx, "Dovecot TLS")["status"] == "broken"


def test_redis_without_bind_protected_mode_is_local(ctx, tmp_path):
    w(tmp_path, "etc/redis.conf", "port 6379\n")
    aps.scan_redis(ctx, str(tmp_path), live=False)
    assert one(ctx, "Redis TLS")["status"] != "broken"
    assert one(ctx, "Redis Authentisierung")["status"] == "unknown"
    ctx.inv.assets.clear()
    ctx.inv._keys.clear()
    w(tmp_path, "etc/redis.conf", "port 6379\nprotected-mode no\n")
    aps.scan_redis(ctx, str(tmp_path), live=False)
    assert one(ctx, "Redis TLS")["status"] == "broken"


def test_ldap_client_bindpw_redacted(ctx, tmp_path):
    w(tmp_path, "etc/ldap/ldap.conf", "URI ldaps://ldap.example.org\nBINDPW BINDSECRET0011\n")
    aps.scan_openldap(ctx, str(tmp_path), live=False)
    one(ctx, "OpenLDAP-Client")
    assert "BINDSECRET0011" not in raw_text(ctx)


def test_mongodb_flow_style_and_unix_socket(ctx, tmp_path):
    w(tmp_path, "etc/mongod.conf", "net: {bindIp: 0.0.0.0, tls: {mode: disabled}}\n")
    aps.scan_mongodb(ctx, str(tmp_path), live=False)
    assert one(ctx, "MongoDB TLS")["status"] == "broken"
    ctx.inv.assets.clear()
    ctx.inv._keys.clear()
    w(tmp_path, "etc/mongod.conf", "net:\n  bindIp: localhost,/tmp/mongodb-27017.sock\n")
    aps.scan_mongodb(ctx, str(tmp_path), live=False)
    assert one(ctx, "MongoDB TLS")["status"] != "broken"
    assert one(ctx, "MongoDB Authentisierung")["status"] != "broken"
