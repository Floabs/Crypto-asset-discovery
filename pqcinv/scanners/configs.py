"""Konfigurationen: SSH, TLS-Dienste, OpenSSL/GnuTLS-Systemrichtlinien, VPN, LUKS, Passwort-Hashes,
Kerberos, Samba, Kernel-Crypto-API. Ausserdem: Index "welche Konfig referenziert welche Datei"
fuer die Zuordnung von Schluesseln/Zertifikaten zu Programmen.
"""
import os
import re

from ..classify import classify, split_suite, worst

PATH_TOKEN = re.compile(r"(/(?:[A-Za-z0-9._@+-]+/)*[A-Za-z0-9._@+-]+\.(?:pem|crt|key|cer|der|p12|pfx|jks|pub|"
                        r"keytab|kbx|gpg|asc|keystore|truststore)|/etc/ssh/ssh_host_[\w]+)\b")


def service_of(cfg):
    m = re.match(r"/etc/systemd/system/(?:[^/]+/)?([^/]+)\.(service|socket)", cfg)
    if m:
        return m.group(1)
    m = re.match(r"/etc/default/([^/]+)", cfg)
    if m:
        return m.group(1)
    m = re.match(r"/etc/([^/]+)", cfg)
    if m:
        svc = m.group(1)
        return {"ssh": "sshd/ssh", "apache2": "Apache httpd", "letsencrypt": "certbot",
                "postfix": "Postfix", "dovecot": "Dovecot", "nginx": "nginx", "openvpn": "OpenVPN",
                "ipsec.conf": "strongSwan", "swanctl": "strongSwan", "wireguard": "WireGuard",
                "haproxy": "HAProxy", "apt": "APT", "postgresql": "PostgreSQL", "mysql": "MySQL/MariaDB",
                "my.cnf.d": "MySQL/MariaDB", "bind": "BIND", "named": "BIND", "unbound": "Unbound",
                "knot": "Knot DNS", "kubernetes": "Kubernetes", "rancher": "k3s/RKE2",
                "krb5kdc": "Kerberos KDC"}.get(svc, svc)
    return cfg


def build_path_refs(ctx, roots=("/etc",)):
    """Welche Konfigurationsdatei verweist auf welchen Schluessel-/Zertifikatspfad?"""
    refs = {}
    fs = ctx.fs
    for root in roots:
        for dp, dns, fns in fs.walk(root):
            for fn in fns:
                p = os.path.join(dp, fn)
                try:
                    if fs.islink(p) or fs.getsize(p) > 512 * 1024:
                        continue
                    with fs.open(p, "rb") as f:
                        data = f.read()
                except OSError:
                    continue
                if b"\0" in data[:1024]:
                    continue
                txt = data.decode(errors="replace")
                for line in txt.splitlines():
                    if line.lstrip().startswith(("#", ";")):
                        continue
                    for m in PATH_TOKEN.finditer(line):
                        refs.setdefault(m.group(1), []).append((p, service_of(p)))
    ctx.path_refs = refs
    ctx.save_raw("configs/path-references.tsv", "\n".join("%s\t%s" % (k, ", ".join("%s:%s" % x for x in v))
                                                          for k, v in sorted(refs.items())))


def _algs(items):
    return [i for i in items if i and classify(i)]


def _proto(ctx, name, *, protocol, path=None, kex=(), auth=(), ciphers=(), macs=(), suites=(), extra=None,
           exposed=False, service="", **kw):
    """Protokoll-Konfiguration als Fundstelle anlegen und einstufen."""
    kex, auth, ciphers, macs = list(kex), list(auth), list(ciphers), list(macs)
    comp = []
    for s in suites:
        comp += split_suite(s)
    algs = _algs(kex + auth + ciphers + macs + comp)
    kex_cls = [classify(k) for k in kex if classify(k)]
    preferred = kex_cls[0]["status"] if kex_cls else ""
    has_pq = any(c["status"] in ("hybrid", "safe") and c["primitive"] in ("kem",) for c in kex_cls)
    flags = []
    if kex_cls:
        if not has_pq:
            flags.append("kein PQ-/Hybrid-Schluesselaustausch angeboten (Harvest-now-decrypt-later)")
        elif preferred not in ("hybrid", "safe"):
            flags.append("PQ-Hybrid vorhanden, aber nicht bevorzugt")
    broken = sorted({classify(a)["name"] for a in algs if classify(a)["status"] == "broken"})
    if broken:
        flags.append("klassisch gebrochene Verfahren aktiviert: " + ", ".join(broken))
    status = worst([classify(a)["status"] for a in algs]) if algs else "unknown"
    return ctx.inv.add("protocol", name, protocol=protocol, path=path, service=service, kex=kex,
                       authentication=auth, ciphers=ciphers, macs=macs, suites=list(suites),
                       kex_status=("hybrid" if has_pq else (worst([c["status"] for c in kex_cls])
                                                            if kex_cls else "")),
                       status=status, flags=flags, exposed=exposed, extra=extra or {}, algorithms=algs, **kw)


# ----------------------------------------------------------------------------- SSH
def scan_ssh(ctx):
    if not ctx.live:
        return scan_ssh_files(ctx)
    if ctx.have("sshd") or os.path.exists("/usr/sbin/sshd"):
        sshd = "sshd" if ctx.have("sshd") else "/usr/sbin/sshd"
        o = ctx.run([sshd, "-T"], raw="configs/sshd-T.txt")
        conf = {}
        for line in o.splitlines():
            p = line.split(None, 1)
            if len(p) == 2:
                conf.setdefault(p[0].lower(), []).append(p[1])
        if not conf.get("kexalgorithms"):
            ctx.note("sshd -T lieferte keine effektive Konfiguration (Root noetig?) - nutze sshd_config")
            conf = parse_sshd_config("/etc/ssh/sshd_config")
        if conf:
            lst = lambda k: [x for v in conf.get(k, []) for x in v.split(",") if x]
            active = ctx.run(["systemctl", "is-active", "ssh"], record=True).strip() or \
                ctx.run(["systemctl", "is-active", "sshd"], record=True).strip()
            _proto(ctx, "OpenSSH-Server (sshd)", protocol="ssh", path="/etc/ssh/sshd_config", service="sshd",
                   kex=lst("kexalgorithms"), auth=lst("hostkeyalgorithms") or lst("pubkeyacceptedalgorithms"),
                   ciphers=lst("ciphers"), macs=lst("macs"), exposed=(active == "active"),
                   extra={"hostkeys": conf.get("hostkey", []), "port": conf.get("port", []),
                          "listenaddress": conf.get("listenaddress", []), "systemd": active,
                          "pubkeyacceptedalgorithms": lst("pubkeyacceptedalgorithms")})
    if ctx.have("ssh"):
        o = ctx.run(["ssh", "-G", "pqc-inventory.invalid"], raw="configs/ssh-G.txt")
        conf = {}
        for line in o.splitlines():
            p = line.split(None, 1)
            if len(p) == 2:
                conf[p[0].lower()] = p[1].split(",")
        if conf:
            _proto(ctx, "OpenSSH-Client (ssh)", protocol="ssh", path="/etc/ssh/ssh_config", service="ssh",
                   kex=conf.get("kexalgorithms", []), auth=conf.get("hostkeyalgorithms", []),
                   ciphers=conf.get("ciphers", []), macs=conf.get("macs", []))


def scan_ssh_files(ctx):
    """Image-Modus: sshd/ssh werden nicht ausgefuehrt, nur explizite Werte aus den Konfigurationsdateien (0008)."""
    fs = ctx.fs
    def lst(conf, k):
        """Offered algorithms of an explicit list; OpenSSH modifiers: +X/^X add X to the default, -X removes it."""
        out = []
        for v in conf.get(k, []):
            v = v.strip()
            if v.startswith("-"):
                continue
            out += [x for x in v.lstrip("+^").split(",") if x]
        return out

    def modified(conf, k):
        return any(v.strip()[:1] in "+-^" for v in conf.get(k, []) if v.strip())

    for role, path, name, svc in (("server", "/etc/ssh/sshd_config", "OpenSSH-Server (sshd)", "sshd"),
                                  ("client", "/etc/ssh/ssh_config", "OpenSSH-Client (ssh)", "ssh")):
        if not fs.isfile(path):
            continue
        conf = parse_sshd_config(path, fs=fs, stop_at=("match",) if role == "server" else ("match", "host"))
        txt = fs.read_text(path)
        if txt is not None:
            ctx.save_raw("configs/" + path.strip("/").replace("/", "_"), txt)
        extra = {"source": "%s (nur explizite Werte, Image)" % path}
        mods = {k: conf[k] for k in ("kexalgorithms", "ciphers", "macs", "hostkeyalgorithms") if modified(conf, k)}
        if mods:
            extra["openssh_modifiers"] = mods
        if role == "server":
            extra.update({"hostkeys": conf.get("hostkey", []), "port": conf.get("port", []),
                          "listenaddress": conf.get("listenaddress", []),
                          "pubkeyacceptedalgorithms": lst(conf, "pubkeyacceptedalgorithms")})
        a = _proto(ctx, name, protocol="ssh", path=path, service=svc, kex=lst(conf, "kexalgorithms"),
                   auth=lst(conf, "hostkeyalgorithms") or lst(conf, "pubkeyacceptedalgorithms"),
                   ciphers=lst(conf, "ciphers"), macs=lst(conf, "macs"), extra=extra)
        if a is not None and not conf.get("kexalgorithms"):
            a["flags"].append("KexAlgorithms nicht gesetzt: OpenSSH-Standard der installierten Version")
        elif a is not None and "kexalgorithms" in mods:
            # +X/-X/^X only change the (unknown) default list: no claim about missing PQ key exchange
            a["flags"] = [f for f in a["flags"] if not f.startswith(("kein PQ-", "PQ-Hybrid vorhanden"))]
            a["kex_status"] = ""
            a["flags"].append("KexAlgorithms aendert nur den OpenSSH-Standard (+/-/^): effektive Liste nicht aufgeloest")
        ctx.note("Image-Scan: %s nicht ausgefuehrt - OpenSSH-Standardwerte nicht aufgeloest, nur explizite Werte aus %s"
                 % ("sshd -T" if role == "server" else "ssh -G", path))


def parse_sshd_config(path, conf=None, fs=None, stop_at=("match",), depth=0, seen=None):
    """sshd_config/ssh_config inkl. Include; jede Datei hoechstens einmal, hoechstens 200 Dateien (0008)."""
    conf = conf if conf is not None else {}
    if fs is None:
        from ..core import _HOST_FS as fs
    seen = set() if seen is None else seen
    real = fs.realpath(path)
    if depth > 16 or real in seen or len(seen) >= 200:
        return conf
    seen.add(real)
    txt = fs.read_text(path, limit=2 * 1024 * 1024)
    if txt is None:
        return conf
    lines = txt.splitlines()
    for line in lines:
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        p = line.split(None, 1)
        if len(p) < 2:
            continue
        k = p[0].lower()
        if k == "include":
            for pat in p[1].split():
                for inc in fs.glob(pat if pat.startswith("/") else "/etc/ssh/" + pat):
                    parse_sshd_config(inc, conf, fs, stop_at, depth + 1, seen)
        elif k in stop_at:
            if (k == "host" and p[1].strip() == "*") or (k == "match" and p[1].strip().lower() == "all"):
                continue          # "Host *" / "Match all" apply globally
            break
        elif k not in conf or k == "hostkey":
            conf.setdefault(k, []).append(p[1])
    return conf


# ---------------------------------------------------------------- TLS-Dienste
def scan_tls_configs(ctx):
    # OpenSSL-Systemkonfiguration
    fs = ctx.fs
    if ctx.live:
        d = ctx.run(["openssl", "version", "-d"], record=True)
        m = re.search(r'OPENSSLDIR: "([^"]+)"', d)
        cnf = os.path.join(m.group(1) if m else "/usr/lib/ssl", "openssl.cnf")
    else:   # OPENSSLDIR of the image's OpenSSL per family (Debian, RHEL/SUSE, Arch/Alpine)
        cnf = next((c for c in ("/usr/lib/ssl/openssl.cnf", "/etc/ssl/openssl.cnf", "/etc/pki/tls/openssl.cnf",
                                "/usr/local/ssl/openssl.cnf") if fs.isfile(c)), "")
    txt = fs.read_text(cnf) if cnf else None
    if txt is not None:
        ctx.save_raw("configs/openssl.cnf", txt)
        vals = {k: v.strip() for k, v in re.findall(r"(?im)^\s*(MinProtocol|CipherString|Ciphersuites|Groups|"
                                                     r"Curves|SignatureAlgorithms)\s*=\s*(.+)$", txt)}
        prov = re.findall(r"(?im)^\s*(\w*oqs\w*|default|legacy|fips)\s*=\s*\w+_sect", txt)
        groups = re.split(r"[:,]", vals.get("Groups", vals.get("Curves", "")))
        _proto(ctx, "OpenSSL-Systemrichtlinie", protocol="tls", path=cnf, service="alle OpenSSL-Anwendungen",
               kex=[g for g in groups if g], extra=dict(vals, providers=prov))
    for p in ("/etc/gnutls/config", "/etc/crypto-policies/config"):
        t = fs.read_text(p)
        if t is not None:
            ctx.save_raw("configs/" + p.strip("/").replace("/", "_"), t)
            pol = [ln.strip() for ln in t.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
            if p == "/etc/crypto-policies/config" and not ctx.live and pol:
                ctx.inv.system["crypto_policy"] = pol[0]
    if ctx.live and ctx.have("update-crypto-policies"):
        pol = ctx.run(["update-crypto-policies", "--show"], raw="configs/crypto-policies.txt").strip()
        ctx.inv.system["crypto_policy"] = pol

    # nginx
    nginx_rx = (r"ssl_protocols\s+([^;]+);", r"ssl_ciphers\s+([^;]+);",
                r"ssl_(?:ecdh_curve|conf_command\s+Groups)\s+([^;]+);", r"ssl_certificate\s+([^;]+);")
    if ctx.live and ctx.have("nginx"):
        o = ctx.run(["nginx", "-T"], raw="configs/nginx-T.txt")
        _webserver_blocks(ctx, "nginx", strip_comments(o), *nginx_rx)
    elif not ctx.live:
        txt = _concat(fs, ["/etc/nginx/nginx.conf"] + fs.glob("/etc/nginx/conf.d/*.conf") +
                      fs.glob("/etc/nginx/sites-enabled/*") + fs.glob("/etc/nginx/http.d/*.conf") +
                      fs.glob("/etc/nginx/default.d/*.conf"))
        if txt:
            ctx.save_raw("configs/nginx-files.txt", txt)
            _webserver_blocks(ctx, "nginx", strip_comments(txt), *nginx_rx)
    # Apache
    files = fs.glob("/etc/apache2/**/*.conf", recursive=True) + fs.glob("/etc/httpd/**/*.conf", recursive=True)
    if files:
        txt = _concat(fs, files)
        ctx.save_raw("configs/apache.txt", txt)
        _webserver_blocks(ctx, "Apache httpd", txt, r"(?im)^\s*SSLProtocol\s+(.+)$", r"(?im)^\s*SSLCipherSuite\s+(.+)$",
                          r"(?im)^\s*SSLOpenSSLConfCmd\s+(?:Curves|Groups)\s+(.+)$", r"(?im)^\s*SSLCertificateFile\s+(\S+)")
    # Postfix / HAProxy
    scan_postfix(ctx, ctx.fs.root, ctx.live)
    # Dovecot: appservices.scan_dovecot (0011, mit Includes, Authentisierung und Passwortschema)
    txt = fs.read_text("/etc/haproxy/haproxy.cfg")
    if txt is not None:
        ctx.save_raw("configs/haproxy.cfg", txt)
        _webserver_blocks(ctx, "HAProxy", strip_comments(txt), r"ssl-min-ver\s+(\S+)", r"ssl-default-bind-ciphers\s+(\S+)",
                          r"(?:ssl-default-bind-curves|curves)\s+(\S+)", r"\bcrt\s+(\S+)")


POSTFIX_KEYS = ("smtpd_tls_security_level", "smtp_tls_security_level", "smtpd_tls_mandatory_protocols",
                "smtpd_tls_protocols", "smtp_tls_mandatory_protocols", "smtpd_tls_mandatory_ciphers",
                "smtpd_tls_ciphers", "tls_high_cipherlist", "tls_medium_cipherlist", "tls_eecdh_auto_curves",
                "tls_ffdhe_auto_groups", "smtpd_tls_cert_file", "smtpd_tls_chain_files", "smtpd_tls_eecdh_grade",
                "smtpd_tls_exclude_ciphers", "tls_config_file")
OLD_TLS = ("SSLv3", "TLSv1", "TLSv1.1")


def postfix_old_protocols(spec):
    """Veraltete Protokolle, die eine Postfix-Protokollangabe zulaesst (>=X, Ausschluss- oder Positivliste)."""
    spec = (spec or "").strip()
    if not spec:
        return []
    m = re.search(r">=\s*(SSLv3|TLSv1(?:\.\d)?)", spec)
    hi = re.search(r"<=\s*(SSLv3|TLSv1(?:\.\d)?)", spec)
    if m or hi:
        lo_i = OLD_TLS.index(m.group(1)) if m and m.group(1) in OLD_TLS else (len(OLD_TLS) if m else 0)
        hi_i = OLD_TLS.index(hi.group(1)) if hi and hi.group(1) in OLD_TLS else len(OLD_TLS) - 1
        return [p for i, p in enumerate(OLD_TLS) if lo_i <= i <= hi_i]
    toks = [t for t in re.split(r"[\s,:]+", spec) if t]
    incl = [t for t in toks if not t.startswith("!")]
    excl = {t[1:] for t in toks if t.startswith("!")}
    return [p for p in OLD_TLS if p in incl] if incl else [p for p in OLD_TLS if p not in excl]


def parse_main_cf(text):
    """Postfix main.cf: name = wert, Fortsetzungszeilen beginnen mit Leerraum."""
    conf, key = {}, None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line[0].isspace() and key:
            conf[key] += " " + line.strip()
            continue
        m = re.match(r"^([\w.-]+)\s*=\s*(.*)$", line)
        if m:
            key = m.group(1)
            conf[key] = m.group(2).strip()
    return conf


def scan_postfix(ctx, root="/", live=None):
    """Postfix-TLS mit effektiven Werten (inkl. Standardwerten); ohne postconf aus main.cf."""
    live = (os.path.abspath(root) == "/") if live is None else live
    from ..rootfs import RootFS
    fs = RootFS(root)
    main_cf = "/etc/postfix/main.cf"
    if live and ctx.have("postconf"):
        from .services import redact
        ctx.save_raw("configs/postconf-n.txt", redact(ctx.run(["postconf", "-n"])))
        o = ctx.run(["postconf"] + list(POSTFIX_KEYS), raw="configs/postconf-tls.txt")
        v = dict(re.findall(r"^(\S+)\s*=\s*(.*)$", o, re.M))
        source = "postconf (effektiv)"
        if not v:
            return
    elif fs.isfile(main_cf):
        from .services import MAX_READ, redact
        txt = fs.read_text(main_cf, limit=MAX_READ)
        if txt is None:
            return
        ctx.save_raw("configs/postfix-main.cf", redact(txt))
        v = parse_main_cf(txt)
        source = "main.cf (nur explizite Werte)"
        ctx.note("postconf nicht verfuegbar: Postfix-Standardwerte (z. B. tls_eecdh_auto_curves) nicht aufgeloest")
    else:
        return
    kex = [x for x in re.split(r"[\s:,]+", v.get("tls_eecdh_auto_curves", "") + " " +
                                v.get("tls_ffdhe_auto_groups", "")) if x]
    grade = (v.get("smtpd_tls_mandatory_ciphers") or "medium").strip()
    spec = v.get("tls_%s_cipherlist" % grade, "")
    suites = []
    if spec and live and ctx.have("openssl"):
        suites = [l.split()[0] for l in ctx.run(["openssl", "ciphers", "-v", re.sub(r"[\s,]+", ":", spec)],
                                                 record=True).splitlines() if l.strip() and not l.startswith("Error")]
    level = (v.get("smtpd_tls_security_level") or "").strip()
    flags = []
    if level in ("", "none") and not v.get("smtpd_tls_cert_file") and not v.get("smtpd_tls_chain_files"):
        flags.append("smtpd bietet kein TLS an (smtpd_tls_security_level=%s, kein Zertifikat)" % (level or "leer"))
    for key in ("smtpd_tls_mandatory_protocols", "smtpd_tls_protocols"):
        old = postfix_old_protocols(v.get(key, ""))
        if old:
            flags.append("veraltete Protokolle nicht ausgeschlossen (%s): %s" % (key, ", ".join(old)))
    if not kex:
        flags.append("tls_eecdh_auto_curves nicht ermittelt: OpenSSL-/Postfix-Standard")
    a = _proto(ctx, "Postfix SMTP-TLS", protocol="tls", path="/etc/postfix/main.cf", service="Postfix",
               kex=kex, suites=suites, extra=dict({k: x for k, x in v.items() if "tls" in k}, source=source))
    if a is not None:
        a["flags"] = a.get("flags", []) + flags


# A quoted word (an unterminated one ends with its line, so the pattern stays linear) or a comment.
COMMENT = re.compile(r"""(?<![^\s;{}])(?:("(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?)|#[^\n]*)""")


def strip_comments(text):
    """nginx/HAProxy: remove # comments. '#' starts one only at the beginning of a word and outside quotes; a comment
    that mentions a directive ("# Read up on ssl_ciphers to ...") must not be read as configuration (0018)."""
    return COMMENT.sub(lambda m: m.group(1) or "", text)


def _webserver_blocks(ctx, name, text, rx_proto, rx_ciph, rx_groups, rx_cert):
    protos = sorted({x.strip() for x in re.findall(rx_proto, text)})
    ciphers = [c for x in re.findall(rx_ciph, text) for c in re.split(r"[:\s]+", x.strip().strip('"')) if c]
    groups = [g for x in re.findall(rx_groups, text) for g in re.split(r"[:,\s]+", x.strip()) if g]
    certs = sorted({x.strip().strip('"') for x in re.findall(rx_cert, text)})
    if not (protos or ciphers or certs or groups):
        return
    # Ciphersuite-Strings sind oft Makros (HIGH:!aNULL) -> ueber openssl aufloesen
    resolved = []
    if ciphers and ctx.live and ctx.have("openssl"):
        spec = ":".join(ciphers)
        resolved = [l.split()[0] for l in ctx.run(["openssl", "ciphers", "-v", spec], record=True).splitlines()
                    if l.strip() and not l.startswith("Error")]
    _proto(ctx, "%s TLS" % name, protocol="tls", service=name, path=None, kex=groups,
           suites=resolved or [c for c in ciphers if not c.startswith(("!", "-", "+"))],
           extra={"protocols": protos, "cipher_spec": ciphers, "certificates": certs})


# ------------------------------------------------------------------------ VPN
def scan_vpn(ctx):
    fs = ctx.fs
    for f in fs.glob("/etc/openvpn/**/*.conf", recursive=True) + fs.glob("/etc/openvpn/**/*.ovpn", recursive=True):
        txt = fs.read_text(f)
        if txt is None:
            continue
        txt = re.sub(r"<(key|tls-auth|tls-crypt|secret)>.*?</\1>", "<\\1>[entfernt]</\\1>", txt, flags=re.S)
        ctx.save_raw("configs/openvpn_" + os.path.basename(f), txt)
        g = lambda k: [x for m in re.findall(r"(?im)^\s*%s\s+(.+)$" % k, txt) for x in re.split(r"[:\s]+", m) if x]
        ciphers = g("cipher") + g("data-ciphers")
        _proto(ctx, "OpenVPN " + os.path.basename(f), protocol="openvpn", path=f, service="OpenVPN",
               kex=(g("ecdh-curve") or ["ECDH"]) + (["DH"] if g("dh") and g("dh")[0] != "none" else []),
               ciphers=ciphers or ["BF-CBC (Default < 2.4)"], macs=g("auth"), suites=g("tls-cipher"),
               extra={"tls-version-min": g("tls-version-min"), "tls-crypt": bool(re.search(r"tls-crypt", txt))})
    for f in fs.glob("/etc/wireguard/*.conf"):
        txt = fs.read_text(f)
        if txt is None:
            ctx.note("WireGuard-Konfiguration %s nicht lesbar (Root noetig)" % f)
            continue
        psk = bool(re.search(r"(?im)^\s*PresharedKey\s*=", txt))
        a = _proto(ctx, "WireGuard " + os.path.basename(f), protocol="wireguard", path=f, service="WireGuard",
                   kex=["X25519"], auth=["X25519"], ciphers=["ChaCha20-Poly1305"], macs=["BLAKE2s"],
                   extra={"preshared_key": psk, "peers": len(re.findall(r"(?im)^\s*\[Peer\]", txt))})
        if a and psk:
            a["flags"] = ["PresharedKey gesetzt: symmetrische PSK-Schicht schuetzt vor Harvest-now-decrypt-later"]
            a["kex_status"] = "hybrid"
    ipsec = [p for p in ["/etc/ipsec.conf"] + fs.glob("/etc/swanctl/**/*.conf", recursive=True) if fs.isfile(p)]
    for f in ipsec:
        txt = fs.read_text(f)
        if txt is None:
            continue
        props = re.findall(r"(?im)^\s*(?:ike|esp|proposals|esp_proposals)\s*=\s*(\S+)", txt)
        toks = [t for p in props for prop in p.split(",") for t in prop.strip("!").split("-") if t]
        groups = [t for t in toks if re.match(r"(modp|ecp|curve|x25519|x448|mlkem|ke\d)", t)]
        _proto(ctx, "IPsec/IKE " + os.path.basename(f), protocol="ipsec", path=f, service="strongSwan",
               kex=[{"curve25519": "X25519", "curve448": "X448"}.get(g, g) for g in groups] or
               ["(Standard-Proposals: ECP/MODP)"], ciphers=[t for t in toks if t.startswith(("aes", "chacha", "3des"))],
               macs=[t for t in toks if t.startswith(("sha", "md5", "prfsha"))], extra={"proposals": props})


# ------------------------------------------------------- Plattenverschluesselung
def scan_disk(ctx):
    if not ctx.live or not ctx.have("lsblk"):     # block devices belong to the host, never to an image
        return
    o = ctx.run(["lsblk", "-nrpo", "NAME,FSTYPE"], raw="configs/lsblk.txt")
    for line in o.splitlines():
        p = line.split()
        if len(p) == 2 and p[1] == "crypto_LUKS":
            d = ctx.run(["cryptsetup", "luksDump", p[0]], raw="configs/luksDump_%s.txt" % os.path.basename(p[0]))
            cipher = re.findall(r"(?im)^\s*cipher(?: name)?:\s*(\S+)", d)
            bits = re.findall(r"(?im)^\s*(?:Cipher key|MK bits|Key):\s*(\d+) bits", d)
            pbkdf = re.findall(r"(?im)^\s*PBKDF:\s*(\S+)", d)
            name = "%s %s" % (cipher[0] if cipher else "?", bits[0] if bits else "")
            if cipher and "xts" in cipher[0] and bits:
                name = "AES-%d-XTS" % (int(bits[0]) // 2) if "aes" in cipher[0] else name
            algs = _algs([name] + pbkdf)
            ctx.inv.add("config", "LUKS %s" % p[0], path=p[0], protocol="luks", service="dm-crypt",
                        details="%s, PBKDF %s, Version %s" % (name, ",".join(sorted(set(pbkdf))) or "-",
                                                              "".join(re.findall(r"(?m)^Version:\s*(\d)", d)[:1])),
                        status=worst([classify(a)["status"] for a in algs]) if algs else "unknown", algorithms=algs)


# -------------------------------------------------------- Passwoerter/Kerberos
def scan_auth(ctx):
    fs = ctx.fs
    shadow = fs.read_text("/etc/shadow") if fs.readable("/etc/shadow") else None
    if shadow is not None:
        ctx.cmdlog.write("$ python: Hash-Praefixe in /etc/shadow zaehlen (keine Hashes ausgeben)\n")
        counts = {}
        for line in shadow.splitlines():
            f = line.split(":")
            if len(f) > 1 and f[1] and f[1][0] not in "!*":
                m = re.match(r"\$(\w+)\$", f[1])
                sch = {"1": "md5crypt", "5": "sha256crypt", "6": "sha512crypt", "y": "yescrypt", "2b": "bcrypt",
                       "2a": "bcrypt", "2y": "bcrypt", "7": "scrypt", "gy": "yescrypt"}.get(m.group(1) if m else "",
                                                                                    "descrypt" if not m else m.group(1))
                counts[sch] = counts.get(sch, 0) + 1
        algs = [k for k in counts if classify(k)]
        if counts:
            ctx.inv.add("config", "Passwort-Hashes (/etc/shadow)", path="/etc/shadow", protocol="password-hash",
                        service="PAM/login", details=", ".join("%s: %d Konto(en)" % kv for kv in sorted(counts.items())),
                        status=worst([classify(a)["status"] for a in algs]) if algs else "unknown", algorithms=algs)
    elif ctx.live or fs.exists("/etc/shadow"):
        ctx.note("/etc/shadow nicht lesbar - Passwort-Hash-Verfahren nicht erfasst (sudo verwenden)")
    txt = fs.read_text("/etc/login.defs")
    if txt is not None:
        m = re.search(r"(?m)^\s*ENCRYPT_METHOD\s+(\S+)", txt)
        if m:
            ctx.inv.system["login_defs_encrypt_method"] = m.group(1)
    txt = fs.read_text("/etc/krb5.conf")
    if txt is not None:
        ctx.save_raw("configs/krb5.conf", txt)
        enc = [e for m in re.findall(r"(?im)^\s*(?:permitted|default_tkt|default_tgs)_enctypes\s*=\s*(.+)$", txt)
               for e in m.split()]
        weak = bool(re.search(r"(?im)^\s*allow_weak_crypto\s*=\s*true", txt))
        names = [re.sub(r"-cts-hmac-sha\d+-\d+", "-CTS", e).replace("aes256", "AES-256").replace("aes128", "AES-128")
                 for e in enc]
        ctx.inv.add("config", "Kerberos (krb5.conf)", path="/etc/krb5.conf", protocol="kerberos",
                    service="Kerberos", details="enctypes: %s%s" % (", ".join(enc) or "Standard",
                                                                    "; allow_weak_crypto=true!" if weak else ""),
                    status="broken" if weak else worst([classify(n)["status"] for n in names if classify(n)] or ["unknown"]),
                    algorithms=_algs(names))
    txt = fs.read_text("/etc/samba/smb.conf")
    if txt is not None:
        ctx.save_raw("configs/smb.conf", txt)
        ntlm = re.search(r"(?im)^\s*ntlm auth\s*=\s*(\S+)", txt)
        minp = re.search(r"(?im)^\s*server min protocol\s*=\s*(\S+)", txt)
        bad = (ntlm and ntlm.group(1).lower() in ("yes", "ntlmv1-permitted")) or (minp and minp.group(1).upper() in ("NT1", "LANMAN1"))
        ctx.inv.add("config", "Samba (smb.conf)", path="/etc/samba/smb.conf", protocol="smb", service="Samba",
                    details="ntlm auth=%s, server min protocol=%s" % (ntlm.group(1) if ntlm else "Standard",
                                                                     minp.group(1) if minp else "Standard"),
                    status="broken" if bad else "unknown", algorithms=["MD5"] if bad else [])


# ------------------------------------------------------------- Kernel / Boot
def scan_kernel(ctx):
    if not ctx.live:
        return scan_kernel_files(ctx)
    if os.path.exists("/proc/crypto"):
        txt = open("/proc/crypto", errors="replace").read()
        ctx.save_raw("configs/proc-crypto.txt", txt)
        names = sorted(set(re.findall(r"(?m)^name\s*:\s*(\S+)", txt)))
        algs = set()
        for n in names:
            for part in re.split(r"[()]", n):
                if part and classify(part):
                    algs.add(classify(part)["name"])
        ctx.inv.lib("Linux-Kernel Crypto API", paths={"/proc/crypto"}, algorithms=algs, probe="/proc/crypto")
        for a in algs:
            ctx.inv.algo(a, where="Linux-Kernel (/proc/crypto)", source="library")
    rel = os.uname().release
    _kernel_config(ctx, "/boot/config-" + rel)
    if ctx.have("mokutil"):
        ctx.inv.system["secure_boot"] = ctx.run(["mokutil", "--sb-state"], raw="configs/mokutil.txt").strip()


def _kernel_config(ctx, cfg):
    txt = ctx.fs.read_text(cfg)
    if txt is None:
        return
    h = re.search(r"CONFIG_MODULE_SIG_HASH=\"(\w+)\"", txt)
    if h:
        ctx.inv.add("config", "Kernel-Modulsignatur", path=cfg, protocol="module-signing", service="Linux-Kernel",
                    details="Hash %s, Modulsignatur-Schluessel i. d. R. RSA-4096 (Distribution)" % h.group(1),
                    status="vulnerable", algorithms=[h.group(1), "RSA"])


def scan_kernel_files(ctx):
    """Image-Modus: kein laufender Kernel (/proc/crypto, uname), nur Kernel-Konfigurationen im Image (0008)."""
    for cfg in ctx.fs.glob("/boot/config-*"):
        _kernel_config(ctx, cfg)


def _concat(fs, files):
    """Mehrere Konfigurationsdateien (Image-Modus: ohne Daemon-Aufruf) als ein Text, mit Dateikopf."""
    parts = []
    for f in files:
        t = fs.read_text(f) if fs.isfile(f) else None
        if t is not None:
            parts.append("# %s\n%s" % (f, t))
    return "\n".join(parts)


def scan_configs(ctx):
    from .appservices import scan_appservices
    from .services import scan_services
    ctx.log("[configs] Konfigurationen: SSH, TLS-Dienste, VPN, LUKS, Passwort-Hashes, Kerberos, Kernel, "
            "Datenbanken, DNSSEC, Kubernetes, Mail, LDAP, Redis, MongoDB")
    services = lambda c: scan_services(c, c.fs.root, c.live)
    services.__name__ = "scan_services"
    appservices = lambda c: scan_appservices(c, c.fs.root, c.live)
    appservices.__name__ = "scan_appservices"
    for fn in (scan_ssh, scan_tls_configs, scan_vpn, scan_disk, scan_auth, scan_kernel, services, appservices):
        try:
            fn(ctx)
        except Exception as ex:   # ein fehlerhafter Teilscan darf den Rest nicht abbrechen
            ctx.note("Teilscan %s fehlgeschlagen: %s" % (fn.__name__, ex))
