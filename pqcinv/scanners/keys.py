"""Schluessel, Zertifikate, Keystores, OpenPGP-Keyrings, SSH-Schluessel - nur Metadaten.

Private Schluessel werden NIE ausgegeben: erfasst werden Typ, Groesse, Fingerprint des
oeffentlichen Teils, Pfad, Rechte, Eigentuemer, Paket und nutzendes Programm.
"""
import base64
import datetime
import hashlib
import os
import re
import shutil

from ..classify import classify, worst
from ..core import file_meta
from .software import DOWNLOAD_CACHE, iter_files, SKIP_DIRS

DEFAULT_KEY_DIRS = ["/etc", "/home", "/root", "/opt", "/srv", "/var/lib", "/var/www", "/usr/local",
                    "/usr/share/ca-certificates", "/usr/lib/ssl", "/usr/share/keyrings", "/usr/lib/jvm",
                    "/var/backups", "/boot/efi", "/usr/share/pki", "/usr/share/ca-certificates-java"]
KEY_SKIP = SKIP_DIRS + ("/var/lib/dpkg", "/var/lib/apt/lists", "/var/lib/docker", "/var/lib/containerd",
                        "/var/cache", "/var/lib/rpm", "/var/lib/dnf", "/var/lib/pacman", "/var/lib/zypp",
                        "/var/lib/flatpak/repo", "/var/lib/snapd/snaps")
EXT_BINARY = (".der", ".cer", ".crt", ".p12", ".pfx", ".jks", ".keystore", ".truststore", ".bcfks",
              ".p7b", ".p7c", ".gpg", ".kbx", ".pgp", ".key", ".keytab", ".pk8", ".cert")
PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n.*?-----END \1-----", re.S)
SSH_PUB_RE = re.compile(rb"^(?:[^\s#]+\s+)?((?:ssh|ecdsa|sk|ssh-ed|rsa-sha2|x509v3)[\w@.-]*)\s+(AAAA[0-9A-Za-z+/=]+)",
                        re.M)
STANDARD_HOMES = ("/home/", "/root/")
TEXTY = (".pem", ".crt", ".conf", ".cnf", ".txt", ".yaml", ".yml", ".json", ".env", ".ovpn", ".cer")

PATH_HINTS = [
    ("/usr/share/ca-certificates/", "Vertrauensanker (Mozilla-CA-Store)", "System-TLS (OpenSSL/GnuTLS/NSS)"),
    ("/etc/ssl/certs/java/", "Java-Truststore", "JVM"),
    ("/etc/ssl/certs/", "System-Zertifikatsspeicher", "System-TLS (OpenSSL/GnuTLS)"),
    ("snakeoil", "Selbstsigniertes Default-Zertifikat (ssl-cert)", "Apache/Nginx/Postfix (Default)"),
    ("/etc/ssh/ssh_host_", "SSH-Host-Schluessel", "sshd (OpenSSH-Server)"),
    ("/.ssh/authorized_keys", "Zugelassene SSH-Login-Schluessel", "sshd (Benutzer-Login)"),
    ("/.ssh/known_hosts", "Bekannte SSH-Server", "ssh (Client)"),
    ("/.ssh/", "SSH-Benutzerschluessel", "ssh (Client)"),
    ("/etc/apt/", "Signaturpruefung von Paketquellen", "APT"),
    ("/usr/share/keyrings/", "Signaturpruefung von Paketquellen", "APT/gpgv"),
    ("/etc/pki/rpm-gpg/", "Signaturpruefung von Paketquellen", "RPM (dnf/yum/zypper)"),
    ("/usr/share/distribution-gpg-keys/", "Signaturpruefung von Paketquellen", "RPM (dnf)"),
    ("/usr/lib/rpm/gnupg/", "Signaturpruefung von Paketquellen", "RPM (zypper)"),
    ("/etc/zypp/", "Signaturpruefung von Paketquellen", "zypper"),
    ("/etc/pacman.d/gnupg/", "Keyring der Paketverwaltung", "pacman-key"),
    ("/usr/share/pacman/keyrings/", "Signaturpruefung von Paketquellen", "pacman"),
    ("/etc/apk/keys/", "Signaturpruefung von Paketquellen", "apk"),
    ("/usr/share/apk/keys/", "Signaturpruefung von Paketquellen", "apk"),
    ("/.gnupg/", "GnuPG-Benutzerschluessel", "gpg"),
    ("/etc/letsencrypt/", "Let's-Encrypt-Zertifikat/-Schluessel", "certbot -> Webserver"),
    ("/var/lib/shim-signed/", "Secure-Boot-MOK (Modulsignatur)", "DKMS/Kernel"),
    ("/var/lib/dkms/", "Secure-Boot-MOK (Modulsignatur)", "DKMS/Kernel"),
    ("/etc/pki/", "PKI-Material", ""), ("/etc/ipsec", "IPsec-Material", "strongSwan"),
    ("/etc/swanctl", "IPsec-Material", "strongSwan"), ("/etc/openvpn", "VPN-Material", "OpenVPN"),
    ("/etc/wireguard", "VPN-Material", "WireGuard"), ("/var/lib/tor", "Tor-Identitaet", "tor"),
    ("/etc/nginx", "TLS-Material", "nginx"), ("/etc/apache2", "TLS-Material", "Apache httpd"),
    ("/etc/postfix", "TLS-Material", "Postfix"), ("/etc/dovecot", "TLS-Material", "Dovecot"),
    ("/etc/kubernetes", "Kubernetes-PKI", "Kubernetes"), ("/etc/docker", "Docker-TLS", "Docker"),
    ("/var/lib/kubelet", "Kubernetes-PKI", "kubelet"), ("/etc/libvirt", "libvirt-TLS", "libvirt"),
    ("/usr/lib/jvm/", "Java-Truststore", "JVM"), ("/certifi/", "Gebuendelter CA-Store", "Python requests"),
    ("/usr/share/doc/", "Beispiel aus Doku", ""),
]


TEST_RE = re.compile(r"/(tests?|testdata|testing|test[-_]?certs?|test[-_]?data|dummyserver|examples?|samples?|"
                     r"fixtures|demo|docs?|vendor(?:ed)?|third_party)/|/usr/share/doc/|/go[\d.]*/src/|_test\.|\.py$|\.rb$|"
                     r"\.go$|\.js$|\.java$|\.c$|\.h$", re.I)


def is_test_material(path):
    """Mit Software ausgeliefertes Test-/Beispielmaterial (oeffentlich bekannt, nicht produktiv)."""
    return bool(TEST_RE.search(path or "") or DOWNLOAD_CACHE.match(path or ""))


# Keyrings with which the package manager verifies repositories (all supported families)
REPO_KEYRING_HINTS = ("/etc/apt/", "/usr/share/keyrings/", "/etc/pki/rpm-gpg/", "/usr/share/distribution-gpg-keys/",
                      "/usr/lib/rpm/gnupg/", "/etc/zypp/", "/usr/share/pacman/keyrings/", "/etc/apk/keys/",
                      "/usr/share/apk/keys/")


def is_repo_keyring(path):
    return any(h in (path or "") for h in REPO_KEYRING_HINTS)


# Trust-store locations of Debian, RHEL/Fedora, SUSE, Arch and Alpine
CA_STORE_HINTS = ("/usr/share/ca-certificates/", "/etc/ssl/certs/", "/certifi/", "/usr/lib/jvm/", "/etc/pki/ca-trust",
                  "/usr/share/pki/ca-trust-source", "/usr/share/pki/trust", "/etc/pki/tls/certs/ca-bundle",
                  "/etc/ca-certificates/", "/var/lib/ca-certificates/", "/etc/ssl/cert.pem", "ca-bundle",
                  "cacerts", "/etc/pki/java/")


# A file with at least this many certificates, nearly all of them CAs, and no private key is a CA bundle wherever it
# lies (applications ship their own copy of the Mozilla list). Server chains have two to five certificates (0018).
BUNDLE_MIN = 10
BUNDLE_CA_SHARE = 0.9


def hint(path):
    for frag, purpose, user in PATH_HINTS:
        if frag in path:
            return purpose, user
    if path.startswith(STANDARD_HOMES):
        u = path.split("/")[2] if path.startswith("/home/") else "root"
        return "Benutzermaterial", "Benutzer " + u
    return "", ""


def _spki_fp(pem_text):
    m = re.search(r"-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----", pem_text, re.S)
    if not m:
        return ""
    try:
        return "SHA256:" + hashlib.sha256(base64.b64decode("".join(m.group(1).split()))).hexdigest()
    except ValueError:
        return ""


def _pk_from_text(text):
    """Algorithmus + Groesse aus 'openssl ... -text' Ausgabe."""
    alg, bits, curve = "", None, ""
    m = re.search(r"Public Key Algorithm:\s*(\S+)", text)
    if m:
        alg = m.group(1)
    m = re.search(r"Public-Key:\s*\((\d+) bit", text)
    if m:
        bits = int(m.group(1))
    m = re.search(r"(?:ASN1 OID|NIST CURVE):\s*(\S+)", text)
    if m:
        curve = m.group(1)
    head = text[:300]
    for k in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
              "ED25519", "ED448", "X25519", "X448"):
        if k in head.upper() or k == alg.upper():
            alg = k
    if not alg:
        if "Modulus" in text or "modulus" in text:
            alg = "RSA"
        elif "pub:" in text and curve:
            alg = "id-ecPublicKey"
        elif re.search(r"\bP:\s*$", text, re.M) and "G:" in text:
            alg = "DSA"
    if re.search(r"slh-?dsa", head, re.I):
        alg = re.search(r"slh-?dsa[\w-]*", head, re.I).group(0)
    return alg, bits, curve


def _algname(alg, bits, curve):
    a = (alg or "").lower()
    if "rsa" in a:
        return "RSA-%d" % bits if bits else "RSA"
    if "ecpublickey" in a or a == "ec":
        return "EC " + curve if curve else "EC"
    if a in ("dsa", "dsaencryption"):
        return "DSA"
    return alg or "unbekannt"


class KeyScanner:
    def __init__(self, ctx):
        self.ctx = ctx
        self.inv = ctx.inv
        self.file_certs = []     # fingerprints of the file being read, in order
        self.refs = {}       # Pfad -> [(Konfigdatei, Dienst)] aus configs-Scanner
        self.now = datetime.datetime.now(datetime.timezone.utc)
        self.bundles = {}    # path of a detected CA bundle -> (certificates, expired)
        self._refs = None    # path_refs with symlinks resolved (nginx: live/x.pem -> ../archive/x1.pem)

    # ------------------------------------------------------------- Zuordnung
    def config_users(self, path):
        """Services whose configuration names the file, directly or through a symlink."""
        fs = self.ctx.fs
        if self._refs is None:
            self._refs = {}
            for p, v in self.ctx.path_refs.items():
                for k in {p, fs.realpath(p)}:
                    self._refs.setdefault(k, []).extend(v)
        if path.startswith("tls://"):
            return []
        return sorted({"%s (%s)" % (svc, cfg) for k in {path, fs.realpath(path)} for cfg, svc in self._refs.get(k, [])})

    def attribution(self, path):
        purpose, user = hint(path)
        users = []
        users += self.config_users(path)
        if user and not users:
            users.append(user)
        return purpose, sorted(set(users))

    def _base(self, path):
        meta = file_meta(path, self.ctx.fs) if not path.startswith("tls://") else {}
        purpose, users = self.attribution(path)
        test = is_test_material(path)
        return {"path": path, "package": self.ctx.pkg_of(path), "file": meta,
                "purpose": "Test-/Beispielmaterial (oeffentlich bekannt)" if test else purpose,
                "used_by": users, "test_material": test}

    # --------------------------------------------------------- Zertifikate
    def cert(self, pem, path, fmt="PEM", source=None):
        out = self.ctx.run(["openssl", "x509", "-noout", "-nameopt", "RFC2253", "-subject", "-issuer",
                            "-startdate", "-enddate", "-serial", "-fingerprint", "-sha256", "-text",
                            "-pubkey"] + (["-inform", "DER"] if fmt == "DER" else []),
                           inp=pem, record=False, timeout=30, binary=(fmt == "DER"))
        if isinstance(out, bytes):
            out = out.decode(errors="replace")
        m = re.search(r"(?im)^sha256 Fingerprint=(\S+)", out)
        if not m:
            return False
        fp = m.group(1).replace(":", "").lower()
        self.file_certs.append(fp)

        def g(rx):
            mm = re.search(rx, out, re.M)
            return mm.group(1).strip() if mm else ""
        subj, iss = g(r"^subject=(.*)$"), g(r"^issuer=(.*)$")
        nb, na = _date(g(r"^notBefore=(.*)$")), _date(g(r"^notAfter=(.*)$"))
        sig = g(r"Signature Algorithm:\s*(\S+)")
        alg, bits, curve = _pk_from_text(out)
        keyname = _algname(alg, bits, curve)
        algs = [x for x in (sig, keyname) if x]
        status = worst([classify(a)["status"] for a in algs if classify(a)] or ["unknown"])
        base = self._base(path)
        ca_store = any(x in path for x in CA_STORE_HINTS)
        flags = []
        exp = na and na < self.now.isoformat()
        if exp:
            flags.append("abgelaufen")
        if na and na > "2030-12-31" and status in ("vulnerable", "broken"):
            flags.append("gueltig ueber 2030 hinaus (CNSA-2.0-Frist)")
        if bits and "RSA" in keyname and bits < 2048:
            flags.append("RSA < 2048 Bit")
        asset = self.inv.add("certificate", _cn(subj) or subj or os.path.basename(path), key=("cert", fp),
                     fingerprint_sha256=fp, subject=subj, issuer=iss, not_before=nb, not_after=na,
                     serial=g(r"^serial=(.*)$"), signature_algorithm=sig, key_algorithm=keyname,
                     key_bits=bits, curve=curve, is_ca="CA:TRUE" in out, self_signed=(subj == iss),
                     spki=_spki_fp(out), format=fmt, ca_store=ca_store, status=status, flags=flags,
                     source=source, algorithms=algs, **base)
        if asset is not None:
            self.inv.certs[fp] = asset
        if path.startswith("tls://") and fp in self.inv.certs:
            self.inv.certs[fp]["in_use"] = True      # served live, wherever its file was found first
        return True

    def classify_certs(self, path, data):
        """After all certificates of a file: recognise a CA bundle and collect the evidence of use. A certificate is
        recorded once, but every place counts, whichever is read first; prioritize() decides (0018)."""
        assets = [self.inv.certs[fp] for fp in dict.fromkeys(self.file_certs) if fp in self.inv.certs]
        # X.509 v1 roots have no CA flag, but they are self-signed
        cas = [a for a in assets if a["is_ca"] or a["self_signed"]]
        bundle = len(assets) >= BUNDLE_MIN and len(cas) >= BUNDLE_CA_SHARE * len(assets) and \
            b"PRIVATE KEY-----" not in data
        store = any(x in path for x in CA_STORE_HINTS)
        if bundle and not store:
            self.bundles[path] = (len(assets), sum("abgelaufen" in a["flags"] for a in assets))
        users = self.config_users(path)
        if not users and not store:
            users = [u for u in [hint(path)[1]] if u and not u.startswith("Benutzer ")]
        for a in assets:
            if bundle and (a["is_ca"] or a["self_signed"]):
                a["bundle"] = True          # a service that reads the bundle trusts these, it does not present them
            elif users:
                a["in_use"] = True
                a["used_by"] = sorted(set(a["used_by"]) | set(users))

    # ------------------------------------------------------- Schluessel (PEM/DER)
    def key(self, blob, path, kind, fmt="PEM", label=""):
        base = self._base(path)
        enc = bool(re.search(rb"ENCRYPTED", blob[:200] if isinstance(blob, bytes) else b"")) or "ENCRYPTED" in label
        alg, bits, curve, spki = "", None, "", ""
        if b"OPENSSH PRIVATE KEY" in blob:
            fmt = "OpenSSH"
            parsed = parse_openssh_private(blob)
            if parsed:
                alg, bits, spki, enc = parsed
        elif label in ("DH PARAMETERS", "X9.42 DH PARAMETERS"):
            o = self.ctx.run(["openssl", "pkeyparam", "-noout", "-text"], inp=blob, record=False, binary=True)
            m = re.search(rb"\((\d+) bit\)", o or b"")
            bits = int(m.group(1)) if m else None
            alg, kind = "DH", "dh-parameters"
        elif label == "CERTIFICATE REQUEST" or label == "NEW CERTIFICATE REQUEST":
            o = self.ctx.run(["openssl", "req", "-noout", "-text", "-pubkey"], inp=blob, record=False, binary=True)
            t = o.decode(errors="replace")
            alg, bits, curve = _pk_from_text(t)
            spki, kind = _spki_fp(t), "csr"
        elif not enc and "PGP" not in label:
            args = ["openssl", "pkey", "-pubout", "-text_pub", "-passin", "pass:"]
            if kind == "public-key":
                args.insert(2, "-pubin")
            if label == "RSA PUBLIC KEY":
                args = ["openssl", "rsa", "-RSAPublicKey_in", "-pubout", "-text", "-noout"]
            if fmt == "DER":
                args[2:2] = ["-inform", "DER"]
            o = self.ctx.run(args, inp=blob, record=False, timeout=20, binary=True)
            t = o.decode(errors="replace")
            alg, bits, curve = _pk_from_text(t)
            spki = _spki_fp(t)
            if not alg and fmt == "DER":
                return False
        elif "PGP" in label:
            alg, fmt = "OpenPGP", "OpenPGP (ASCII-armored)"
        name = _algname(alg, bits, curve) if alg else ("verschluesselt (Typ ohne Passwort nicht lesbar)" if enc else "unbekannt")
        cl = classify(name if "RSA" not in name else "RSA %s" % (bits or "")) if alg else None
        flags = []
        meta = base["file"]
        if kind == "private-key" and meta and (meta.get("world_readable")):
            flags.append("privater Schluessel weltlesbar!")
        if kind == "private-key" and not enc and alg:
            flags.append("unverschluesselt gespeichert")
        if bits and "RSA" in name and bits < 2048:
            flags.append("RSA < 2048 Bit")
        self.inv.add(kind, os.path.basename(path), key=(kind, path, spki or hashlib.sha1(blob[:4096]).hexdigest()),
                     format=fmt, key_algorithm=name, key_bits=bits, curve=curve, encrypted=enc,
                     spki=spki, status=cl["status"] if cl else "unknown", flags=flags,
                     algorithms=[name] if cl else [], **base)
        return True

    # ---------------------------------------------------------- SSH-Public-Keys
    def ssh_pub(self, path):
        with self.ctx.fs.tool_file(path, self.ctx.tmp) as hp:
            o = self.ctx.run(["ssh-keygen", "-l", "-f", hp], record=False, timeout=20) if hp else ""
        base = self._base(path)
        b = os.path.basename(path)
        role = {"authorized_keys": "SSH-Login-Berechtigung", "authorized_keys2": "SSH-Login-Berechtigung",
                "known_hosts": "bekannter SSH-Server"}.get(b, "SSH-Public-Key")
        n = 0
        for line in o.splitlines():
            m = re.match(r"(\d+) (\S+) (.*) \(([\w-]+)\)$", line.strip())
            if not m:
                continue
            bits, fp, comment, alg = int(m.group(1)), m.group(2), m.group(3), m.group(4)
            name = "RSA-%d" % bits if alg == "RSA" else alg
            cl = classify(name)
            self.inv.add("public-key", "%s %s" % (alg, comment if b not in ("known_hosts",) else "")[:80],
                         key=("sshpub", path, fp), format="OpenSSH", key_algorithm=name, key_bits=bits,
                         spki=fp, role=role, status=cl["status"] if cl else "unknown",
                         flags=["RSA < 2048 Bit"] if alg == "RSA" and bits < 2048 else [],
                         algorithms=[name], **base)
            n += 1
        return n

    # --------------------------------------------------------------- Keystores
    def pkcs12(self, path, data):
        with self.ctx.fs.tool_file(path, self.ctx.tmp) as hp:
            o = self.ctx.run(["openssl", "pkcs12", "-in", hp, "-nokeys", "-info", "-passin", "pass:"],
                             record=False, timeout=20) if hp else ""
        if "BEGIN CERTIFICATE" in o:
            for m in PEM_RE.finditer(o.encode()):
                self.cert(m.group(0), path, source="PKCS#12")
            prot = "ohne Passwort"
        else:
            prot = "passwortgeschuetzt (Inhalt nicht geprueft)"
        mac = re.search(r"MAC: (\S+)", o)
        enc = re.findall(r"PKCS7 Encrypted data: (.*)", o) + re.findall(r"Shrouded Keybag: (.*)", o)
        algs = [x for x in ([mac.group(1)] if mac else []) if classify(x)]
        self.inv.add("keystore", os.path.basename(path), key=("ks", path), format="PKCS#12",
                     protection=prot, details="; ".join(enc), status=worst([classify(a)["status"] for a in algs])
                     if algs else "unknown", algorithms=algs, **self._base(path))

    def jks(self, path):
        o = ""
        with self.ctx.fs.tool_file(path, self.ctx.tmp) as hp:
            for pw in ("changeit", ""):
                o = self.ctx.run(["keytool", "-list", "-v", "-keystore", hp, "-storepass", pw], record=False,
                                 timeout=60) if hp and self.ctx.have("keytool") else ""
                if "Keystore type" in o:
                    break
        algs, nkeys, ncerts = set(), 0, 0
        for m in re.finditer(r"Signature algorithm name: (\S+)", o):
            algs.add(m.group(1))
        for m in re.finditer(r"Subject Public Key Algorithm: (.*)", o):
            algs.add(m.group(1).strip())
        nkeys = len(re.findall(r"Entry type: PrivateKeyEntry", o))
        ncerts = len(re.findall(r"Entry type: trustedCertEntry", o))
        algs = {a for a in algs if classify(a)}
        self.inv.add("keystore", os.path.basename(path), key=("ks", path), format="JKS/PKCS#12 (Java)",
                     protection="Standardpasswort/leer" if "Keystore type" in o else "passwortgeschuetzt",
                     details="%d private Schluessel, %d vertrauenswuerdige Zertifikate" % (nkeys, ncerts),
                     status=worst([classify(a)["status"] for a in algs]) if algs else "unknown",
                     algorithms=sorted(algs), **self._base(path))

    def pgp(self, path, kbx=False):
        """OpenPGP-Keyring read-only auswerten (Kopie in temporaeres GNUPGHOME)."""
        if not self.ctx.have("gpg"):
            return
        with self.ctx.fs.tool_file(path, self.ctx.tmp) as hp:
            if not hp:
                return
            home = os.path.join(self.ctx.tmp, "gnupg-" + hashlib.sha1(path.encode()).hexdigest()[:8])
            os.makedirs(home, mode=0o700, exist_ok=True)
            if kbx:
                shutil.copy(hp, os.path.join(home, "pubring.kbx"))
                cmd = ["gpg", "--homedir", home, "--batch", "--with-colons", "--with-keygrip", "--list-keys"]
            else:
                cmd = ["gpg", "--homedir", home, "--batch", "--with-colons", "--with-keygrip", "--show-keys", hp]
            o = self.ctx.run(cmd, record=False, timeout=60)
        secdir = os.path.join(os.path.dirname(path), "private-keys-v1.d")
        fs = self.ctx.fs
        secret_grips = {f[:-4] for f in fs.listdir(secdir)} if kbx and fs.isdir(secdir) else set()
        uid, cur = "", None
        for line in o.splitlines():
            f = line.split(":")
            if f[0] in ("pub", "sub"):
                if cur:
                    self._pgp_add(path, cur, uid, secret_grips)
                algo = {"1": "RSA", "2": "RSA", "3": "RSA", "16": "ElGamal", "17": "DSA", "18": "ECDH",
                        "19": "ECDSA", "22": "EdDSA", "25": "X25519", "27": "Ed25519"}.get(f[3], "Algo-" + f[3])
                curve = f[16] if len(f) > 16 else ""
                cur = {"type": f[0], "algo": algo, "bits": int(f[2] or 0), "keyid": f[4],
                       "expires": f[6], "curve": curve, "grip": ""}
                if f[0] == "pub":
                    uid = ""
            elif f[0] == "uid" and not uid:
                uid = f[9]
            elif f[0] == "grp" and cur:
                cur["grip"] = f[9]
        if cur:
            self._pgp_add(path, cur, uid, secret_grips)

    def _pgp_add(self, path, k, uid, secret_grips):
        curve = k["curve"]
        if k["algo"] == "RSA":
            name = "RSA-%d" % k["bits"]
        elif curve in ("ed25519", "ed448") or k["algo"] == "EdDSA":
            name = "Ed25519" if "448" not in curve else "Ed448"
        elif curve in ("cv25519", "cv448") or k["algo"] == "X25519":
            name = "X25519" if "448" not in curve else "X448"
        elif "ky" in curve.lower() or "kyber" in curve.lower():
            name = "X25519+ML-KEM-768"
        else:
            name = "%s %s" % (k["algo"], curve) if curve else k["algo"]
        cl = classify(name)
        has_secret = k["grip"] in secret_grips
        self.inv.add("private-key" if has_secret else "public-key", "OpenPGP %s %s" % (k["keyid"], uid)[:90],
                     key=("pgp", path, k["keyid"]), format="OpenPGP", key_algorithm=name, key_bits=k["bits"],
                     curve=curve, role="OpenPGP-%s" % ("Hauptschluessel" if k["type"] == "pub" else "Unterschluessel"),
                     expires=_epoch(k["expires"]), spki="keyid:" + k["keyid"],
                     status=cl["status"] if cl else "unknown", algorithms=[name] if cl else [],
                     flags=["geheimer Schluessel vorhanden"] if has_secret else [], **self._base(path))

    # ------------------------------------------------------------------ Lauf
    def scan(self, roots):
        ctx = self.ctx
        ctx.log("[keys] Schluessel, Zertifikate, Keystores (nur Metadaten)")
        ctx.cmdlog.write("$ python: Dateien <= %d MB unter %s nach PEM/DER/OpenSSH/PKCS#12/JKS/OpenPGP durchsuchen\n"
                         "$ openssl x509 -noout -text -fingerprint -sha256 -pubkey   # je Zertifikat\n"
                         "$ openssl pkey [-pubin] -pubout -text_pub   # je Schluessel (oeffentlicher Teil)\n"
                         "$ ssh-keygen -l -f <datei>   # OpenSSH-Schluessel, authorized_keys, known_hosts\n"
                         "$ gpg --homedir <tmp> --with-colons --show-keys|--list-keys   # OpenPGP-Keyrings\n"
                         "$ openssl pkcs12 -info -nokeys -passin pass: ; keytool -list -v   # Keystores\n"
                         % (ctx.max_file // 1048576, " ".join(roots)))
        n = 0
        for path, st in iter_files(roots, skip=KEY_SKIP, fs=ctx.fs):
            if st.st_size == 0 or st.st_size > ctx.max_file:
                continue
            low = path.lower()
            try:
                with ctx.fs.open(path, "rb") as f:
                    head = f.read(4096)
                    interesting = (b"-----BEGIN " in head or head.startswith((b"ssh-", b"ecdsa-", b"sk-"))
                                   or low.endswith(EXT_BINARY + (".pub",))
                                   or os.path.basename(low) in ("authorized_keys", "authorized_keys2",
                                                                "known_hosts", "pubring.kbx", "cacerts")
                                   or head[:4] in (b"\xfe\xed\xfe\xed", b"\x05\x02\x00\x00"))
                    if not interesting and not (st.st_size > 4096 and low.endswith(TEXTY)):
                        continue
                    data = head + f.read()
                    if not interesting and b"-----BEGIN " not in data:
                        continue
            except OSError:
                continue
            n += self.handle(path, data, low)
            if self.file_certs:
                self.classify_certs(path, data)
        ctx.log("   %d Krypto-Objekte in Dateien gefunden" % n)
        if self.bundles:
            ctx.note("CA-Buendel ausserhalb des Systemspeichers als Vertrauensanker eingestuft (%d; [abgelaufen/gesamt]): %s" % (
                len(self.bundles), ", ".join("%s [%d/%d]" % (p, exp, cnt)
                                             for p, (cnt, exp) in sorted(self.bundles.items()))))

    def handle(self, path, data, low):
        n = 0
        b = os.path.basename(low)
        self.file_certs = []
        if b"-----BEGIN " in data:
            for m in PEM_RE.finditer(data):
                label = m.group(1).decode()
                blob = m.group(0)
                if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
                    n += self.cert(blob.replace(b"TRUSTED CERTIFICATE", b"CERTIFICATE"), path)
                elif "PRIVATE KEY" in label:
                    n += self.key(blob, path, "private-key", label=label)
                elif label in ("PUBLIC KEY", "RSA PUBLIC KEY"):
                    n += self.key(blob, path, "public-key", label=label)
                elif label in ("DH PARAMETERS", "X9.42 DH PARAMETERS", "CERTIFICATE REQUEST",
                               "NEW CERTIFICATE REQUEST"):
                    n += self.key(blob, path, "dh-parameters" if "DH" in label else "csr", label=label)
                elif label == "PGP PUBLIC KEY BLOCK":
                    self.pgp(path)
                    n += 1
                elif label == "PGP PRIVATE KEY BLOCK":
                    n += self.key(blob, path, "private-key", label=label)
            return n
        if b in ("authorized_keys", "authorized_keys2", "known_hosts") or \
                (low.endswith(".pub") and SSH_PUB_RE.search(data[:2000])):
            return self.ssh_pub(path)
        if data[:4] == b"\xfe\xed\xfe\xed" or b == "cacerts" or low.endswith((".jks", ".keystore", ".truststore")):
            self.jks(path)
            return 1
        if low.endswith((".p12", ".pfx")):
            self.pkcs12(path, data)
            return 1
        if b == "pubring.kbx":
            self.pgp(path, kbx=True)
            return 1
        if low.endswith((".gpg", ".pgp")) and data[:1] in (b"\x99", b"\x98", b"\xc6", b"\x95", b"\x94"):
            self.pgp(path)
            return 1
        if data[:4] == b"\x05\x02\x00\x00" or low.endswith(".keytab"):
            return self.keytab(path)
        if data[:1] == b"\x30" and low.endswith((".der", ".cer", ".crt", ".cert", ".key", ".pk8")):
            if self.cert(data, path, fmt="DER"):
                return 1
            return int(self.key(data, path, "private-key", fmt="DER") or self.key(data, path, "public-key", fmt="DER"))
        return 0

    def keytab(self, path):
        if not self.ctx.have("klist"):
            self.inv.add("keystore", os.path.basename(path), key=("ks", path), format="Kerberos keytab",
                         details="klist nicht installiert", status="unknown", **self._base(path))
            return 1
        with self.ctx.fs.tool_file(path, self.ctx.tmp) as hp:
            o = self.ctx.run(["klist", "-k", "-e", hp], record=False, timeout=20) if hp else ""
        enc = set(re.findall(r"\(([\w-]+)\)\s*$", o, re.M))
        algs = [e for e in enc if classify(e.replace("aes256-cts-hmac-sha1-96", "AES-256-CTS")
                                           .replace("aes128-cts-hmac-sha1-96", "AES-128-CTS"))]
        self.inv.add("keystore", os.path.basename(path), key=("ks", path), format="Kerberos keytab",
                     details=", ".join(sorted(enc)), status=worst([classify(a)["status"] for a in algs]) if algs
                     else "unknown", algorithms=algs, **self._base(path))
        return 1


def _sshstr(b, o):
    n = int.from_bytes(b[o:o + 4], "big")
    return b[o + 4:o + 4 + n], o + 4 + n


def ssh_pub_info(blob):
    """Typ, Bitlaenge und SHA256-Fingerprint eines OpenSSH-Public-Key-Blobs."""
    typ, o = _sshstr(blob, 0)
    typ = typ.decode(errors="replace")
    bits = None
    if typ.startswith("ssh-rsa") or typ.startswith("rsa-"):
        e, o = _sshstr(blob, o)
        n, o = _sshstr(blob, o)
        bits = len(n.lstrip(b"\0")) * 8
        alg = "RSA"
    elif "ed25519" in typ:
        alg, bits = "ED25519", 256
    elif "ed448" in typ:
        alg, bits = "ED448", 456
    elif "ecdsa" in typ:
        alg, bits = "ECDSA", int(re.search(r"nistp(\d+)", typ).group(1)) if "nistp" in typ else None
    elif "dss" in typ:
        alg, bits = "DSA", 1024
    else:
        alg = typ
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return alg, bits, fp, typ


def parse_openssh_private(pem):
    """openssh-key-v1: oeffentlicher Teil und Cipher stehen unverschluesselt im Container."""
    try:
        body = b"".join(l.strip() for l in pem.splitlines() if l and not l.startswith(b"-----"))
        raw = base64.b64decode(body)
        if not raw.startswith(b"openssh-key-v1\0"):
            return None
        o = len(b"openssh-key-v1\0")
        cipher, o = _sshstr(raw, o)
        _, o = _sshstr(raw, o)        # kdfname
        _, o = _sshstr(raw, o)        # kdfoptions
        o += 4                        # Anzahl Schluessel
        pub, o = _sshstr(raw, o)
        alg, bits, fp, typ = ssh_pub_info(pub)
        if alg == "ECDSA" and bits:
            alg = "ECDSA-P%d" % bits
        return alg, bits, fp, cipher != b"none"
    except (ValueError, IndexError, AttributeError):
        return None


def _cn(subj):
    m = re.search(r"CN=((?:\\,|[^,])+)", subj or "")
    return m.group(1) if m else ""


def _date(s):
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            return datetime.datetime.strptime(s.replace("  ", " "), fmt).strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass
    return s


def _epoch(s):
    try:
        return datetime.datetime.fromtimestamp(int(s), datetime.timezone.utc).strftime("%Y-%m-%d")
    except (ValueError, TypeError):
        return ""


def scan_keys(ctx, roots=None):
    KeyScanner(ctx).scan(roots or DEFAULT_KEY_DIRS)
