"""Assertions on one distribution's scan output (runs inside the container, stdlib only).

Usage: check_scan.py <out-dir> <family> <package-db> <purl-type> [--image <host-bait-file> [rootfs|image]]
With --image the scan is an offline scan run on the host, of the exported container (--root, 0008, scan target
rootfs) or of its `docker save` archive (--image, 0013, scan target image):
algorithms come from library symbols instead of `openssl list`, and the bait file that the image's
symlinks point at must not appear in any output.
Exit 0 when every check passes; prints one line per check.
"""
import csv
import json
import os
import re
import sys

OUT, FAMILY, PKGDB, PURL = sys.argv[1:5]
IMAGE = len(sys.argv) > 6 and sys.argv[5] == "--image"
BAIT = open(sys.argv[6]).read().strip() if IMAGE else None
TARGET = sys.argv[7] if IMAGE and len(sys.argv) > 7 else "rootfs"
SCAN = os.path.join(OUT, "scan")
failures = []


def check(name, ok, detail=""):
    print("%s %s%s" % ("PASS" if ok else "FAIL", name, (" -- " + detail) if detail and not ok else ""))
    if not ok:
        failures.append(name)


def read(name):
    with open(os.path.join(SCAN, name), encoding="utf-8") as f:
        return f.read()


for f in ("cbom.cdx.json", "report.md", "report.html", "findings.sarif", "findings.csv", "summary.json",
          "commands.log"):
    check("output file %s" % f, os.path.isfile(os.path.join(SCAN, f)))
if failures:
    sys.exit(1)

cbom = json.loads(read("cbom.cdx.json"))
check("CycloneDX 1.6 header", cbom.get("bomFormat") == "CycloneDX" and cbom.get("specVersion") == "1.6")
props = {p["name"]: p["value"] for p in cbom["metadata"]["component"].get("properties", [])}
check("os family detected", props.get("os:family") == FAMILY, "got %r" % props.get("os:family"))
check("package database detected", props.get("os:package-db") == PKGDB, "got %r" % props.get("os:package-db"))

libs = [c for c in cbom["components"] if c["type"] == "library"]
owned = [c for c in libs if c.get("purl", "").startswith("pkg:%s/" % PURL)]
check("crypto libraries found", len(libs) >= 2, "%d libraries" % len(libs))
check("libraries mapped to %s packages (purl pkg:%s/...)" % (PKGDB, PURL), len(owned) >= 1,
      "purls: %s" % [c.get("purl") for c in libs][:8])
check("package versions resolved", all(c.get("version") for c in owned) and bool(owned))
ossl = [c for c in libs if c["name"].startswith("OpenSSL")]
check("OpenSSL library owned by a package", any(c.get("purl") for c in ossl),
      "OpenSSL components: %s" % [(c["name"], c.get("purl"), [o["location"] for o in
                                   c.get("evidence", {}).get("occurrences", [])]) for c in ossl])

algos = {c["name"] for c in cbom["components"] if c["type"] == "cryptographic-asset"
         and c.get("cryptoProperties", {}).get("assetType") == "algorithm"}
check("algorithms from %s" % ("library symbols (image)" if IMAGE else "openssl list"),
      any(a.startswith("AES") for a in algos) and any("SHA" in a for a in algos), "%d algorithms" % len(algos))
if IMAGE:
    check("scan target is %s" % TARGET, props.get("pqcinv:scan-target") == TARGET, str(props))
    if TARGET == "image":
        check("image provenance recorded", str(props.get("pqcinv:image-digest", "")).startswith("sha256:") and
              bool(props.get("pqcinv:image-ref")) and bool(props.get("pqcinv:image-platform")), str(props))
    check("kernel of the scanning host not reported", props.get("kernel") == "-", str(props.get("kernel")))

with open(os.path.join(SCAN, "findings.csv"), encoding="utf-8") as f:
    rows = list(csv.DictReader(f, delimiter=";"))
by_path = {}
for r in rows:
    by_path.setdefault(r["path"], []).append(r)


def find(path):
    return by_path.get(path, [])


wr = find("/srv/e2e/world-readable.key")
check("world-readable RSA key is P1", any(r["priority"].startswith("P1") and "RSA" in r["algorithms"] for r in wr),
      str(wr))
check("EC P-256 certificate found", any("P-256" in r["algorithms"] or "P256" in r["algorithms"].replace("-", "")
                                         or "secp256r1" in r["algorithms"] or "prime256v1" in r["algorithms"]
                                         for r in find("/etc/e2e-tls/server.crt")), str(find("/etc/e2e-tls/server.crt")))
check("Ed25519 SSH key found", any("ED25519" in r["algorithms"].upper() for r in find("/root/.ssh/id_ed25519")),
      str(find("/root/.ssh/id_ed25519")))
sec = [r for r in rows if r["kind"] == "secret" and r["path"] == "/srv/e2e/app/.env"]
check("secrets in .env found", len(sec) >= 2, str(sec))

# 0009 service configuration fixtures (tests/distro/service-fixtures.sh)
SERVICE_SECRETS = ("E2eMyCnfClientPw0009", "E2eDnssecPrivate0009", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
svc = {r["name"]: r for r in rows if r["kind"] in ("protocol", "config")}


def svc_row(prefix):
    hits = [r for n, r in svc.items() if n.startswith(prefix)]
    return hits[0] if hits else {}


pg = svc_row("PostgreSQL 16 TLS")
check("PostgreSQL 16 TLS default curve prime256v1", "prime256v1" in pg.get("algorithms", ""), str(pg))
pga = svc_row("PostgreSQL 16 Authentisierung")
check("PostgreSQL md5 auth found", "MD5" in pga.get("algorithms", ""), str(pga))
my = svc_row("MySQL TLS")
check("MySQL tls_kex hybrid group", "MLKEM768" in my.get("algorithms", ""), str(my))
dk = svc_row("DNSSEC-Schluessel e2e.example KSK")
check("DNSSEC ECDSA key file", "ECDSAP256SHA256" in dk.get("algorithms", ""), str(dk))
k8 = svc_row("kube-apiserver TLS")
check("kube-apiserver 1.33 hybrid key exchange derived", "MLKEM768" in k8.get("algorithms", ""), str(k8))
enc = svc_row("etcd-Verschluesselung secrets")
check("etcd secret encryption AES-256-CBC", "AES-256-CBC" in enc.get("algorithms", ""), str(enc))
kdc = svc_row("Kerberos KDC")
check("Kerberos KDC RC4 enctype", "arcfour-hmac" in kdc.get("algorithms", ""), str(kdc))

# 0011 fixtures: Dovecot, Exim, OpenLDAP, Redis, MongoDB (findings.csv holds the German status label)
BROKEN = "klassisch gebrochen"
SERVICE_SECRETS += ("E2eDovecotDbPw0011", "E2eSlapdRootPw0011", "E2eRedisPw0011", "E2eRedisAclPw0011", "E2eEximAuthPw0011")
dv = svc_row("Dovecot TLS")
check("Dovecot hybrid curve list", "MLKEM768" in dv.get("algorithms", ""), str(dv))
dva = svc_row("Dovecot Authentisierung")
check("Dovecot CRAM-MD5 + SSHA512 scheme", "MD5" in dva.get("algorithms", "") and "SSHA512" in dva.get("algorithms", ""),
      str(dva))
ex = svc_row("Exim SMTP-AUTH")
check("Exim AUTH PLAIN without TLS condition is broken", ex.get("status") == BROKEN, str(ex))
ld = svc_row("OpenLDAP Passwortspeicherung")
check("OpenLDAP default {SSHA} and cleartext rootpw", "{SSHA}" in ld.get("algorithms", "") and
      "{CLEARTEXT}" in ld.get("algorithms", ""), str(ld))
rd = svc_row("Redis TLS")
check("Redis without TLS on 0.0.0.0 is broken", rd.get("status") == BROKEN, str(rd))
mg = svc_row("MongoDB TLS")
check("MongoDB without TLS on all interfaces is broken", mg.get("status") == BROKEN, str(mg))

# 0012 STARTTLS: fake mail services from tests/distro/fake_starttls.py (live scan only; an image does not run)
if not IMAGE:
    sm = svc_row("SMTP-Dienst 127.0.0.1:2525")
    check("STARTTLS SMTP handshake: key exchange and suite recorded",
          sm.get("kind") == "protocol" and "AES" in sm.get("algorithms", "") and
          ("X25519" in sm.get("algorithms", "") or "MLKEM" in sm.get("algorithms", "")), str(sm))
    check("STARTTLS SMTP: plaintext login before TLS flagged", "Klartext-Anmeldung" in sm.get("flags", ""), str(sm))
    # the fixture certificate is also on disk (/etc/e2e-tls): deduplicated by fingerprint, the handshake adds an
    # occurrence to the same CBOM component instead of a second CSV row
    check("STARTTLS SMTP certificate inventoried",
          any(o.get("location") == "tls://127.0.0.1:2525" for c in cbom["components"]
              for o in (c.get("evidence") or {}).get("occurrences", [])))
    po = svc_row("POP3-Dienst 127.0.0.1:110")
    check("POP3 without STLS: unencrypted, loopback only -> P4",
          po.get("priority", "").startswith("P4") and "kein STARTTLS" in po.get("flags", ""), str(po))

leaks = []
for dp, _, fns in os.walk(OUT):
    for fn in fns:
        try:
            with open(os.path.join(dp, fn), encoding="utf-8", errors="replace") as f:
                t = f.read()
        except OSError:
            continue
        if (BAIT and BAIT in t) or "E2eS3cretValue" in t or "AKIAE2ETESTE2ETEST77" in t or "BEGIN PRIVATE KEY" in t or \
                any(m in t for m in SERVICE_SECRETS):
            leaks.append(os.path.relpath(os.path.join(dp, fn), OUT))
check("no secret or private key material in output%s" % (", no host file behind image symlinks" if IMAGE else ""),
      not leaks, str(leaks))

# 0007 SARIF + HTML (schema validation of the SARIF runs on the host: validate_sarif.py)
sarif = json.loads(read("findings.sarif"))
res = sarif["runs"][0]["results"]
check("SARIF 2.1.0 header", sarif.get("version") == "2.1.0" and sarif["runs"][0]["tool"]["driver"]["name"]
      == "pqc-inventory")
check("SARIF has one result per prioritised finding",
      len(res) == sum(1 for r in rows if r["priority"].startswith("P")), "%d results" % len(res))
wr_res = [r for r in res if r["ruleId"] == "pqc/world-readable-private-key" and
          r["locations"][0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri")
          == "srv/e2e/world-readable.key"]
check("SARIF: world-readable key is an error", bool(wr_res) and wr_res[0]["level"] == "error",
      str([r["ruleId"] for r in res][:10]))
page = read("report.html")
check("HTML report is a complete document", page.startswith("<!DOCTYPE html>") and page.rstrip().endswith("</html>"))
style = page.split("<style>", 1)[-1].split("</style>", 1)[0]
check("HTML report loads nothing", not re.search(r"<(link|img|iframe|object|embed)\b|<[a-z][^>]* (src|srcset)=", page)
      and "url(" not in style and "@import" not in style, "external reference in report.html")
check("HTML report lists every finding", page.count("<tr data-prio=") == len(rows),
      "%d rows, %d findings" % (page.count("<tr data-prio="), len(rows)))

report = read("report.md")
check("report names the distribution", cbom["metadata"]["component"]["version"] in report)
check("no Python traceback in commands.log", "Traceback (most recent call last)" not in read("commands.log"))

if os.environ.get("PQC_E2E_EXTERNAL") == "1" and not IMAGE:
    sbom = os.path.join(SCAN, "raw", "sbom", "syft.cdx.json")
    pkgs = []
    if os.path.isfile(sbom) and os.path.getsize(sbom):
        pkgs = json.loads(read(os.path.join("raw", "sbom", "syft.cdx.json"))).get("components", [])
    check("syft SBOM of the live host is not empty", len(pkgs) >= 1, "%d components" % len(pkgs))
    check("syft reported no error", "syft lieferte keine SBOM" not in report and "syft meldete" not in report,
          str([ln for ln in report.splitlines() if "syft" in ln][:5]))
    check("npm package from the syft SBOM is in the CBOM",
          any(c["name"] == "node-forge (npm)" and c.get("version") == "1.3.1" for c in libs), str([c["name"] for c in libs]))
    check("system packages are not listed twice",
          not [c["name"] for c in libs if re.search(r"\((deb|rpm|alpm|apk|\?)\)$", c["name"])],
          str([c["name"] for c in libs]))
    syft_cmd = [ln for ln in read("commands.log").splitlines() if ln.startswith("$ syft ")]
    check("syft runs with the bounded settings of a host scan", len(syft_cmd) == 1 and
          "--select-catalogers=-file,language" in syft_cmd[0] and "go/pkg/mod" in syft_cmd[0], str(syft_cmd))

user = os.path.join(OUT, "scan-user", "report.md")
if os.path.isdir(os.path.join(OUT, "scan-user")):
    ok = os.path.isfile(user)
    check("unprivileged scan completed", ok)
    if ok:
        with open(user, encoding="utf-8") as f:
            check("unprivileged scan notes reduced visibility", "Nicht als root" in f.read())

print("\n%d check(s) failed" % len(failures) if failures else "\nall checks passed")
sys.exit(1 if failures else 0)
