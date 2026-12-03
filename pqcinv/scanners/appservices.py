"""Weitere Dienste (0011): Dovecot (IMAP/POP3), Exim (SMTP), OpenLDAP (slapd und Client-ldap.conf),
Redis/Valkey und MongoDB.

Wie ``services`` (0009): nur Konfigurationsdateien unter ``root`` werden gelesen, unter einem anderen ``root``
(Image, Fixture-Baum) begrenzt ueber ``RootFS``. Werkzeuge, die den laufenden Dienst beschreiben (``doveconf -n``,
``exim -bP``/``-bV``), laufen nur bei ``live=True``; beide geben nur Konfiguration aus und aendern nichts.

Geheimes Material wird nie ausgegeben:
  * OpenLDAP ``rootpw``/``olcRootPW``: nur das Schema-Praefix ({SSHA}, {ARGON2} ...) wird ausgewertet, der Wert
    (auch base64-kodiert in LDIF) bleibt im Speicher; LDIF-Dateien werden nicht nach raw/ kopiert.
  * Redis ``requirepass``/``masterauth``, ACL-Passwoerter (``>pw``) und -Hashes (``#hex``) sowie Passwortzeilen
    aller Dateien werden vor dem Kopieren nach raw/ entfernt.
  * Dovecot ``*.conf.ext`` (SQL-/LDAP-Zugangsdaten) werden nur nach dem Passwortschema durchsucht, nie kopiert.
"""
import base64
import binascii
import re

from ..classify import classify
from .configs import _proto
from .services import (LOOPBACK, TLS_OLD, _cfg, _glob, _host, _isfile, _j, _live, _read, _real,
                       _resolve_ciphers, _running, _save, _set_broken, _split, redact)

MAX_INCLUDES = 200
# gleicher Text wie bei MySQL/MariaDB (0009): Gruppen nicht konfiguriert -> OpenSSL-Standard
OPENSSL_DEFAULT_GROUPS = ("TLS-Gruppen nicht konfiguriert: OpenSSL-Standard der Bibliothek (mit OpenSSL >= 3.5 "
                          "X25519MLKEM768) - siehe OpenSSL-Systemrichtlinie bzw. Live-Handshake")
WILDCARD = {"*", "0.0.0.0", "::", "[::]", "0.0.0.0/0", "::/0", ""}


def _nonlocal(addrs):
    """True, wenn eine der Adressen nicht nur Loopback ist (Platzhalter = alle Schnittstellen)."""
    return any(a.strip("[]") not in LOOPBACK and not a.startswith("127.") for a in addrs) or not addrs


def _addrs(value):
    """Adresslisten (Komma/Leerzeichen/Semikolon getrennt), IPv6 bleibt erhalten."""
    return [x for x in re.split(r"[\s,;]+", (value or "").replace("<;", " ").strip().strip("'\"")) if x]


def _schemes(values):
    """Passwortschemata in {SCHEMA}-Schreibweise normalisieren (Dovecot: SHA512-CRYPT, OpenLDAP: {SSHA})."""
    out = []
    for v in values:
        v = v.strip().strip("'\"")
        if not v:
            continue
        v = v if v.startswith("{") else "{%s}" % v
        if v.upper() not in (x.upper() for x in out):
            out.append(v.upper())
    return out


def _mark_broken(asset, flag):
    """Wie services._set_broken, aber ohne den Hinweis doppelt aufzufuehren, wenn er schon in flags steht."""
    if asset is not None:
        asset["flags"] = [f for f in asset.get("flags", []) if f != flag]
        _set_broken(asset, flag)


def _known(algs):
    return [a for a in algs if classify(a)]


# --------------------------------------------------------------------------- Dovecot
DOVECOT_TOP = ("etc/dovecot/dovecot.conf", "usr/local/etc/dovecot/dovecot.conf")
CLEARTEXT_MECHS = {"plain", "login"}


def _dovecot_files(root, path, files, depth=0):
    """dovecot.conf mit !include / !include_try (relativ zum Verzeichnis der Datei, Glob erlaubt)."""
    if depth > 8 or len(files) >= MAX_INCLUDES or any(_real(root, path) == _real(root, f) for f, _ in files):
        return files
    txt = _read(root, path)
    if txt is None:
        return files
    files.append((path, txt))
    base = path.rsplit("/", 1)[0]
    for m in re.finditer(r"(?m)^\s*!include(?:_try)?\s+(\S+)", txt):
        inc = m.group(1).strip("'\"")
        host = inc if inc.startswith("/") else _host(root, base) + "/" + inc
        for f in _glob(root, host.lstrip("/")):
            _dovecot_files(root, f, files, depth + 1)
    return files


def parse_dovecot(text):
    """Einstellungen ``name = wert`` auf oberster Ebene (Bloecke wie ``protocol imap { }`` werden uebersprungen,
    ``passdb``/``userdb`` liefern ihr Passwortschema). Spaetere Zuweisungen gewinnen."""
    conf, schemes, depth = {}, [], 0
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.endswith("{"):
            depth += 1
            continue
        if line.startswith("}"):
            depth = max(0, depth - 1)
            continue
        m = re.match(r"^([A-Za-z_][\w]*)\s*=\s*(.*)$", line)
        if not m:
            continue
        key, val = m.group(1).lower(), m.group(2).strip().strip("'\"")
        if key in ("default_pass_scheme", "passdb_default_password_scheme", "default_password_scheme"):
            schemes.append(val)
        elif key == "args":
            schemes += re.findall(r"(?i)\bscheme=(\S+)", val)
        elif depth == 0:
            conf[key] = val
    return conf, schemes


def scan_dovecot(ctx, root="/", live=None):
    live = _live(root, live)
    tops = [p for p in _glob(root, *DOVECOT_TOP) if _isfile(root, p)]
    if not tops:
        return
    files = _dovecot_files(root, tops[0], [])
    for path, txt in files:
        if not path.endswith(".conf.ext"):      # Zugangsdaten (SQL/LDAP/passwd-file): nie kopieren
            _save(ctx, "dovecot", root, path, txt)
    text = "\n".join(t for _, t in files)
    source = "Konfigurationsdateien"
    if live and ctx.have("doveconf"):
        out = ctx.run(["doveconf", "-n"])
        if out.strip():
            ctx.save_raw("configs/services/doveconf-n.txt", redact(out))
            text, source = out, "doveconf -n"
    conf, schemes = parse_dovecot(text)
    # Passwortschema auch aus den Erweiterungsdateien (SQL/LDAP/passwd-file): nur gelesen, nie kopiert
    for ext in _glob(root, "etc/dovecot/*.conf.ext", "etc/dovecot/conf.d/*.conf.ext"):
        t = _read(root, ext) or ""
        schemes += re.findall(r"(?im)^\s*default_pass(?:word)?_scheme\s*=\s*(\S+)", t)
    main = _host(root, tops[0])
    ssl = conf.get("ssl", "yes").lower()
    listen = _addrs(conf.get("listen", "*, ::"))
    nonlocal_ = _nonlocal(listen)
    v24 = any(k.startswith("ssl_server_") or k == "auth_allow_cleartext" for k in conf)
    flags = []
    minp = conf.get("ssl_min_protocol", "TLSv1.2")
    if TLS_OLD.match(minp.strip()) or minp.strip().upper() in ("ANY", "SSLV3"):
        flags.append("ssl_min_protocol erlaubt TLS 1.0/1.1: %s" % minp)
    kex = _split(conf.get("ssl_curve_list", "").replace(":", " "))
    if not kex and ssl != "no":
        flags.append(OPENSSL_DEFAULT_GROUPS)
    suites = _resolve_ciphers(ctx, conf.get("ssl_cipher_list", ""), live) + \
        _split(conf.get("ssl_cipher_suites", ""))
    extra = {k: conf[k] for k in sorted(conf) if k.startswith("ssl") and "key" not in k and "password" not in k}
    extra.update(source=source, version="2.4" if v24 else "2.3 (oder Standardwerte)")
    if "auth_allow_cleartext" in conf:
        cleartext_ok = conf["auth_allow_cleartext"].lower() in ("yes", "true", "1")
    else:
        cleartext_ok = conf.get("disable_plaintext_auth", "yes").lower() in ("no", "false", "0")
    if ssl == "required":       # Dovecot verlangt dann TLS vor jeder Anmeldung
        cleartext_ok = False
    a = _proto(ctx, "Dovecot TLS (%s)" % main, protocol="tls", path=main, service="Dovecot",
               kex=[] if ssl == "no" else kex, suites=[] if ssl == "no" else suites,
               exposed=_running({"dovecot"}, live) and nonlocal_ and ssl != "no", extra=extra)
    if a is not None:
        a["flags"] = a.get("flags", []) + flags
        if ssl == "no":
            if nonlocal_:
                _set_broken(a, "TLS deaktiviert (ssl = no), Dienst lauscht auf %s: E-Mails und Anmeldungen "
                               "unverschluesselt" % ", ".join(listen or ["*"]))
            else:
                a["flags"].insert(0, "TLS deaktiviert, nur lokale Verbindungen")
        elif ssl == "yes" and cleartext_ok:
            a["flags"].append("ssl = yes ohne Pflicht: Klartextverbindungen (ohne STARTTLS) moeglich")

    mechs = [m.upper() for m in _split(conf.get("auth_mechanisms", "plain"))]
    sch = _schemes(schemes)
    aflags = []
    if cleartext_ok and CLEARTEXT_MECHS & {m.lower() for m in mechs}:
        aflags.append("Klartext-Anmeldung (PLAIN/LOGIN) ohne TLS erlaubt (%s)" % (
            "auth_allow_cleartext = yes" if "auth_allow_cleartext" in conf else "disable_plaintext_auth = no"))
    if not sch:
        aflags.append("Passwortschema nicht konfiguriert (passdb-Standard, Benutzerdatenbank pruefen)")
    au = _cfg(ctx, "Dovecot Authentisierung (%s)" % main, path=main, protocol="password-auth", service="Dovecot",
              details="auth_mechanisms: %s; Passwortschema: %s" % (" ".join(mechs) or "-", ", ".join(sch) or "-"),
              algorithms=_known(mechs + sch), flags=aflags)
    if au is not None and aflags and aflags[0].startswith("Klartext-Anmeldung") and nonlocal_:
        _mark_broken(au, aflags[0])


# ------------------------------------------------------------------------------ Exim
EXIM_CONF = ("var/lib/exim4/config.autogenerated", "etc/exim4/exim4.conf", "etc/exim/exim.conf", "etc/exim.conf",
             "etc/mail/exim.conf", "usr/local/etc/exim/configure", "etc/exim4/exim4.conf.template")
EXIM_TLS = ("tls_advertise_hosts", "tls_certificate", "tls_privatekey", "tls_require_ciphers", "tls_eccurve",
            "openssl_options", "auth_advertise_hosts", "daemon_smtp_ports", "tls_on_connect_ports",
            "local_interfaces")
EXIM_DEFAULTS = {"tls_advertise_hosts": "*", "tls_eccurve": "auto", "auth_advertise_hosts": "*",
                 "openssl_options": "+no_sslv2 +no_sslv3 +single_dh_use +no_ticket +no_renegotiation"}


def exim_preprocess(text, macros=None):
    """Exim-Makros (``NAME = wert``, Grossbuchstabe am Anfang) und ``.ifdef/.ifndef/.else/.endif`` aufloesen,
    ``.include`` wird ignoriert (Debian: config.autogenerated ist bereits zusammengefuegt)."""
    macros = dict(macros or {})
    out, stack = [], []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        while line.endswith("\\") and i + 1 < len(lines):          # Fortsetzungszeilen
            i += 1
            line = line[:-1] + lines[i].lstrip()
        i += 1
        s = line.strip()
        active = all(stack)
        m = re.match(r"^\.(ifdef|ifndef)\s+(\S+)", s)
        if m:
            cond = (m.group(2) in macros) == (m.group(1) == "ifdef")
            stack.append(active and cond)
            continue
        if s == ".else" and stack:
            parent = all(stack[:-1])
            stack[-1] = parent and not stack[-1]
            continue
        if s == ".endif" and stack:
            stack.pop()
            continue
        if not active or s.startswith("#") or not s:
            continue
        m = re.match(r"^([A-Z][A-Z0-9_]*)\s*==?\s*(.*)$", s)
        if m:
            macros[m.group(1)] = m.group(2)
            continue
        for name in sorted(macros, key=len, reverse=True):
            if name in s:
                s = re.sub(r"\b%s\b" % re.escape(name), lambda _m, v=macros[name]: v, s)
        out.append(s)
    return out, macros


def parse_exim(text):
    """Hauptoptionen (vor dem ersten ``begin``) und Authenticators (``begin authenticators``)."""
    lines, _ = exim_preprocess(text)
    main, auths, section, cur = {}, [], "main", None
    for s in lines:
        m = re.match(r"^begin\s+(\w+)", s)
        if m:
            section, cur = m.group(1).lower(), None
            continue
        if section == "main":
            m = re.match(r"^(?:hide\s+)?(\w+)\s*=\s*(.*)$", s)
            if m:
                main[m.group(1).lower()] = m.group(2).strip()
            elif re.match(r"^(?:no_)?\w+$", s):
                main[s.lower()] = ""
        elif section == "authenticators":
            m = re.match(r"^([\w-]+):\s*$", s) or re.match(r"^([\w-]+):\s+(\S.*)$", s)
            if m and "=" not in s.split(":", 1)[0]:
                cur = {"name": m.group(1)}
                auths.append(cur)
                if m.lastindex == 2:
                    s = m.group(2)
                else:
                    continue
            m = re.match(r"^(?:hide\s+)?(\w+)\s*=\s*(.*)$", s)
            if m and cur is not None:
                cur[m.group(1).lower()] = m.group(2).strip()
    return main, auths


EXIM_SECRET = re.compile(r"(?i)^(\s*(?:hide\s+\S+|server_condition|server_secret|client_send|client_secret|"
                         r"server_password|client_password|[\w]*_servers|ldap_default_servers)\s*=\s*).*$")


def exim_redact(text):
    """Exim: Werte von ``hide``-Optionen, server_condition/server_secret, client_send/client_secret und
    Datenbank-Serverlisten (``mysql_servers = host/db/user/passwort``) entfernen, dann allgemeines redact()."""
    return redact("\n".join(EXIM_SECRET.sub(r"\1[entfernt]", line) for line in text.splitlines()))


def exim_list(value):
    """Exim-Liste: Trenner ``:`` (``::`` = woertlicher Doppelpunkt, z. B. IPv6), ``<X`` waehlt einen anderen."""
    v = (value or "").strip()
    sep = ":"
    m = re.match(r"^<\s*(\S)", v)
    if m:
        sep, v = m.group(1), v[m.end():]
    if sep == ":":
        v = v.replace("::", "\0")
    return [x.strip().replace("\0", ":") for x in v.split(sep) if x.strip()]


def _exim_hosts_empty(v):
    v = (v or "").strip().strip("'\"")
    return v in ("", ":", "!*", "! *")


def scan_exim(ctx, root="/", live=None):
    live = _live(root, live)
    path = next((p for p in _glob(root, *EXIM_CONF) if _isfile(root, p)), None)
    if path is None:
        return
    txt = _read(root, path) or ""
    if path.endswith("exim4.conf.template"):        # Debian-Split-Konfiguration ohne erzeugte Datei
        parts = [txt] + [(_read(root, f) or "") for f in _glob(root, "etc/exim4/conf.d/*/*")]
        local = _read(root, _j(root, "etc/exim4/update-exim4.conf.conf")) or ""
        txt = "\n".join(parts)
        if "dc_use_split_config='true'" in local:
            ctx.note("Exim: Split-Konfiguration ohne config.autogenerated - Reihenfolge der conf.d-Teile angenommen")
    ctx.save_raw("configs/services/exim_%s" % re.sub(r"[^A-Za-z0-9._-]+", "_", _host(root, path).strip("/")),
                 exim_redact(txt))
    main, auths = parse_exim(txt)
    source = _host(root, path)
    bin_ = next((b for b in ("exim4", "exim") if ctx.have(b)), None) if live else None
    lib = ""
    if bin_:
        o = ctx.run([bin_, "-bP"] + list(EXIM_TLS[:6]), raw="configs/services/exim-bP.txt")
        for k, v in re.findall(r"(?m)^\s*(?:no_)?(\w+)\s*=\s*(.*)$", o):
            if k in EXIM_TLS:
                main[k] = v.strip()
        bv = ctx.run([bin_, "-bV"], raw="configs/services/exim-bV.txt")
        lib = "GnuTLS" if "GnuTLS" in bv else ("OpenSSL" if "OpenSSL" in bv else "")
        source = "%s -bP" % bin_
    eff = dict(EXIM_DEFAULTS, **{k: v for k, v in main.items() if k in EXIM_TLS})
    flags = []
    offered = not _exim_hosts_empty(eff["tls_advertise_hosts"])
    if offered and not eff.get("tls_certificate"):
        offered = False
        flags.append("tls_certificate nicht gesetzt: STARTTLS wird nicht angeboten bzw. schlaegt fehl")
    elif not offered:
        flags.append("tls_advertise_hosts leer: STARTTLS wird nicht angeboten")
    curve = eff.get("tls_eccurve", "auto").strip()
    kex = [] if curve.lower() in ("auto", "") else _split(curve.replace(":", " "))
    if lib == "GnuTLS":
        flags.append("Exim mit GnuTLS: Gruppen und Protokolle ueber die Prioritaetszeichenkette "
                     "tls_require_ciphers (tls_eccurve wirkt nicht)")
        kex = [g for g in re.findall(r"\+GROUP-([\w-]+)", eff.get("tls_require_ciphers", ""))]
    if not kex and offered:
        flags.append(OPENSSL_DEFAULT_GROUPS)
    ciphers = eff.get("tls_require_ciphers", "")
    if re.search(r"(?i)-no_tlsv1(?:_1)?\b", eff.get("openssl_options", "")) or \
            re.search(r"(?i)\+VERS-TLS1\.[01]\b", ciphers):
        flags.append("TLS 1.0/1.1 ausdruecklich erlaubt (openssl_options / tls_require_ciphers)")
    suites = [] if lib == "GnuTLS" else _resolve_ciphers(ctx, ciphers, live)
    # Exim: optionaler Port als ".port" (127.0.0.1.25, ::1.25)
    ifaces = [re.sub(r"\.\d+$", "", x) if x.count(".") == 4 or (":" in x and "." in x) else x
              for x in exim_list(main.get("local_interfaces", ""))]
    nonlocal_ = _nonlocal(ifaces) if ifaces else True
    extra = {k: eff[k] for k in EXIM_TLS if k in eff and k != "tls_privatekey"}
    extra.update(source=source, tls_library=lib or "unbekannt")
    a = _proto(ctx, "Exim SMTP-TLS (%s)" % _host(root, path), protocol="tls", path=_host(root, path), service="Exim",
               kex=kex if offered else [], suites=suites if offered else [],
               exposed=_running({"exim", "exim4"}, live) and nonlocal_ and offered, extra=extra)
    if a is not None:
        a["flags"] = a.get("flags", []) + flags

    if not auths:
        return
    names, aflags, tls_only = [], [], True
    adv = eff["auth_advertise_hosts"]
    adv_tls = bool(re.search(r"tls_(?:in_)?cipher", adv))
    # nur Server-Authenticators (Debian liefert aktive Client-Authenticators fuer Smarthosts mit)
    auths = [a for a in auths if any(k.startswith("server_") for k in a)]
    if not auths:
        return
    for au in auths:
        pub = (au.get("public_name") or au.get("name") or "").strip().strip("'\"").upper()
        drv = au.get("driver", "").lower()
        if not pub:
            continue
        names.append(pub)
        cond = au.get("server_advertise_condition", "")
        if pub in ("PLAIN", "LOGIN") or drv == "plaintext":
            if not re.search(r"tls_(?:in_)?cipher", cond) and not adv_tls and not _exim_hosts_empty(adv):
                tls_only = False
                aflags.append("AUTH %s auch ohne TLS angeboten (keine server_advertise_condition auf "
                              "$tls_in_cipher)" % pub)
    au = _cfg(ctx, "Exim SMTP-AUTH (%s)" % _host(root, path), path=_host(root, path), protocol="password-auth",
              service="Exim", details="Authenticators: %s" % (", ".join(names) or "-"),
              algorithms=_known(names), flags=aflags)
    if au is not None and not tls_only and nonlocal_:
        _mark_broken(au, next(f for f in aflags if f.startswith("AUTH ")))


# --------------------------------------------------------------------------- OpenLDAP
SLAPD_D = ("etc/ldap/slapd.d", "etc/openldap/slapd.d", "usr/local/etc/openldap/slapd.d")
SLAPD_CONF = ("etc/ldap/slapd.conf", "etc/openldap/slapd.conf", "usr/local/etc/openldap/slapd.conf")
LDAP_CLIENT = ("etc/ldap/ldap.conf", "etc/openldap/ldap.conf", "usr/local/etc/openldap/ldap.conf")
SLAPD_DEFAULTS = ("etc/default/slapd", "etc/sysconfig/slapd", "etc/conf.d/slapd")
PROTO_MIN = {"3.0": "SSLv3", "3.1": "TLS 1.0", "3.2": "TLS 1.1", "3.3": "TLS 1.2", "3.4": "TLS 1.3"}
SLAPD_KEYS = {"tlsciphersuite": "cipher", "tlsprotocolmin": "protomin", "tlsecname": "ecname",
              "tlscertificatefile": "cert", "tlscertificate": "cert", "tlsverifyclient": "verifyclient",
              "passwordhash": "hash", "password-hash": "hash", "security": "security", "rootpw": "rootpw"}


def ldif_records(text):
    """LDIF in Attribut-Wert-Paare: Fortsetzungszeilen (fuehrendes Leerzeichen) zusammenfuegen, ``::`` = base64."""
    out, cur = [], None
    for line in text.splitlines():
        if line.startswith(" ") and cur is not None:
            cur[1] += line[1:]
            continue
        if cur is not None:
            out.append(cur)
            cur = None
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([\w;-]+)(::?)\s*(.*)$", line)
        if m:
            cur = [m.group(1), m.group(3), m.group(2) == "::"]
    if cur is not None:
        out.append(cur)
    res = []
    for k, v, b64 in out:
        if b64:
            try:
                v = base64.b64decode(v).decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                v = ""
        res.append((k, v))
    return res


def _pw_scheme(value):
    """Schema eines userPassword-/rootpw-Werts: {SSHA} ..., sonst Klartext. Der Wert selbst wird verworfen."""
    m = re.match(r"^\s*(\{[\w.-]+\})", value or "")
    return m.group(1).upper() if m else "{CLEARTEXT}"


def parse_slapd(pairs):
    conf, rootpw = {}, []
    for k, v in pairs:
        key = k.lower()
        key = key[3:] if key.startswith("olc") else key
        name = SLAPD_KEYS.get(key)
        if name == "rootpw":
            rootpw.append(_pw_scheme(v))
        elif name == "hash":
            conf.setdefault("hash", []).extend(v.split())
        elif name:
            conf[name] = v.strip()
    return conf, rootpw


def _slapd_listeners(root):
    for d in SLAPD_DEFAULTS:
        t = _read(root, _j(root, d))
        if t is None:
            continue
        m = re.search(r"(?m)^\s*SLAPD_(?:SERVICES|URLS)\s*=\s*[\"']?([^\"'\n]*)", t)
        if m:
            return m.group(1).split()
    return ["ldap:///"]


def scan_openldap(ctx, root="/", live=None):
    live = _live(root, live)
    pairs, src = [], None
    for d in SLAPD_D:
        files = [f for f in _glob(root, d + "/cn=config.ldif", d + "/cn=config/*.ldif") if _isfile(root, f)]
        if files:
            src = _host(root, _j(root, d))
            for f in files:
                pairs += ldif_records(_read(root, f) or "")
            break
    if src is None:
        for c in SLAPD_CONF:
            p = _j(root, c)
            t = _read(root, p)
            if t is None:
                continue
            src = _host(root, p)
            for line in t.splitlines():
                s = line.split("#", 1)[0].strip() if not line.lstrip().startswith("#") else ""
                m = re.match(r"^(\S+)\s+(.*)$", s)
                if m:
                    pairs.append((m.group(1), m.group(2)))
            _save(ctx, "slapd", root, p, re.sub(r"(?im)^(\s*rootpw\s+)\S.*$", r"\1[entfernt]", t))
            break
    if src is not None:
        _scan_slapd(ctx, root, live, src, pairs)
    for c in LDAP_CLIENT:
        p = _j(root, c)
        t = _read(root, p)
        if t is not None:
            _scan_ldap_client(ctx, root, p, t)
            break


def _scan_slapd(ctx, root, live, src, pairs):
    conf, rootpw = parse_slapd(pairs)
    urls = _slapd_listeners(root)
    plain_net = any(re.match(r"(?i)^ldap://(?:/|\*|0\.0\.0\.0|\[::\])?", u) and not
                    re.match(r"(?i)^ldap://(127\.|localhost|\[::1\])", u) for u in urls)
    tls_net = any(u.lower().startswith("ldaps://") for u in urls)
    flags = []
    tls = bool(conf.get("cert"))
    if not tls:
        flags.append("kein TLS-Zertifikat (TLSCertificateFile): weder StartTLS noch ldaps")
    pm = conf.get("protomin", "")
    if pm and pm in PROTO_MIN and pm < "3.3":
        flags.append("TLSProtocolMin %s erlaubt %s" % (pm, PROTO_MIN[pm]))
    kex = _split(conf.get("ecname", "").replace(":", " "))
    if tls and not kex:
        flags.append(OPENSSL_DEFAULT_GROUPS)
    sec = conf.get("security", "")
    if tls and plain_net and not re.search(r"\b(?:tls|ssf|simple_bind)=(?:[1-9]\d*)", sec):
        flags.append("security tls=/ssf= nicht gesetzt: Simple Bind ohne TLS auf ldap:// moeglich")
    suites = _resolve_ciphers(ctx, conf.get("cipher", ""), live)
    extra = {k: v for k, v in conf.items() if k in ("cipher", "protomin", "ecname", "verifyclient", "security")}
    extra.update(listeners=" ".join(urls))
    a = _proto(ctx, "OpenLDAP slapd TLS (%s)" % src, protocol="tls", path=src, service="OpenLDAP",
               kex=kex if tls else [], suites=suites if tls else [],
               exposed=_running({"slapd"}, live) and (plain_net or tls_net) and tls, extra=extra)
    if a is not None:
        a["flags"] = a.get("flags", []) + flags
        if not tls and plain_net:
            _set_broken(a, "TLS nicht konfiguriert, slapd lauscht auf ldap://: Bind-Passwoerter unverschluesselt")
    hashes = _schemes(conf.get("hash") or ["{SSHA}"])
    hflags = [] if conf.get("hash") else ["password-hash nicht gesetzt: OpenLDAP-Standard {SSHA} (gesalzenes SHA-1)"]
    if "{CLEARTEXT}" in rootpw:
        hflags.append("rootpw im Klartext in der Konfiguration")
    _cfg(ctx, "OpenLDAP Passwortspeicherung (%s)" % src, path=src, protocol="password-auth", service="OpenLDAP",
         details="password-hash: %s; rootpw: %s" % (" ".join(hashes), ", ".join(rootpw) or "-"),
         algorithms=_known(sorted(set(hashes + rootpw), key=(hashes + rootpw).index)), flags=hflags)


def _scan_ldap_client(ctx, root, path, text):
    conf = {}
    for line in text.splitlines():
        m = re.match(r"^\s*([A-Za-z_]+)\s+(.*?)\s*$", line)
        if m and not line.lstrip().startswith("#"):
            conf[m.group(1).upper()] = m.group(2)
    # nur TLS_CACERT (Paketstandard vieler Distributionen) ist keine eigene Fundstelle
    if not any(k in conf for k in ("URI", "TLS_REQCERT", "TLS_PROTOCOL_MIN", "TLS_CIPHER_SUITE", "TLS_ECNAME")):
        return
    _save(ctx, "ldap-client", root, path, re.sub(r"(?im)^(\s*(?:bindpw|rootbindpw)\s+)\S.*$", r"\1[entfernt]", text))
    host = _host(root, path)
    flags = []
    req = conf.get("TLS_REQCERT", "demand").lower()
    pm = conf.get("TLS_PROTOCOL_MIN", "")
    if pm in PROTO_MIN and pm < "3.3":
        flags.append("TLS_PROTOCOL_MIN %s erlaubt %s" % (pm, PROTO_MIN[pm]))
    uris = conf.get("URI", "").split()
    if any(u.lower().startswith("ldap://") and not re.match(r"(?i)^ldap://(127\.|localhost|\[::1\])", u)
           for u in uris):
        flags.append("URI ldap:// ohne TLS (StartTLS muss die Anwendung anfordern)")
    kex = _split(conf.get("TLS_ECNAME", "").replace(":", " "))
    if not kex:
        flags.append(OPENSSL_DEFAULT_GROUPS)
    a = _proto(ctx, "OpenLDAP-Client (%s)" % host, protocol="tls", path=host, service="OpenLDAP",
               kex=kex, suites=_resolve_ciphers(ctx, conf.get("TLS_CIPHER_SUITE", ""), False),
               extra={k: v for k, v in conf.items() if k.startswith("TLS_") or k == "URI"})
    if a is not None:
        a["flags"] = a.get("flags", []) + flags
        if req in ("never", "allow"):
            _set_broken(a, "TLS_REQCERT %s: Server-Zertifikat wird nicht geprueft (Man-in-the-Middle)" % req)


# ------------------------------------------------------------------------ Redis / Valkey
REDIS_CONF = ("etc/redis/redis.conf", "etc/redis.conf", "etc/redis/*.conf", "etc/valkey/valkey.conf",
              "etc/valkey.conf", "etc/valkey/*.conf", "usr/local/etc/redis.conf")


def redis_redact(text):
    """Redis-spezifische Geheimnisse entfernen: masterauth, ACL-Regeln ``>passwort``/``<passwort``/``#hash``."""
    out = []
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        if re.match(r"(?i)^\s*(masterauth|requirepass|masteruser|tls-key-file-pass|tls-client-key-file-pass)\s",
                    body):
            body = re.sub(r"(?i)^(\s*\S+\s+).*$", r"\1[entfernt]", body)
        elif re.match(r"(?i)^\s*user\s", body):
            body = re.sub(r"(?<=\s)[<>#!]\S+", "[entfernt]", body)
        out.append(body + line[len(body):])
    return redact("".join(out))


def parse_redis(root, path, conf=None, files=None, depth=0):
    conf = {} if conf is None else conf
    files = [] if files is None else files
    if depth > 8 or len(files) >= MAX_INCLUDES:
        return conf, files
    txt = _read(root, path)
    if txt is None:
        return conf, files
    files.append((path, txt))
    for line in txt.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        p = s.split(None, 1)
        key, val = p[0].lower(), (p[1] if len(p) > 1 else "").strip()
        if key == "include":
            for f in _glob(root, val.strip("'\"").lstrip("/")):
                parse_redis(root, f, conf, files, depth + 1)
        elif key == "user":
            conf.setdefault("__users", []).append(val)
        else:
            conf[key] = val.strip("'\"")
    return conf, files


def scan_redis(ctx, root="/", live=None):
    live = _live(root, live)
    seen = set()
    for path in _glob(root, *REDIS_CONF):
        if not _isfile(root, path) or _real(root, path) in seen or "sentinel" in path.rsplit("/", 1)[-1]:
            continue
        conf, files = parse_redis(root, path)
        for f, _ in files:
            seen.add(_real(root, f))
        if not any(k in conf for k in ("port", "bind", "tls-port", "requirepass", "aclfile", "__users")):
            continue
        for f, txt in files:
            ctx.save_raw("configs/services/redis_%s" % re.sub(r"[^A-Za-z0-9._-]+", "_", _host(root, f).strip("/")),
                         redis_redact(txt))
        _redis_findings(ctx, root, live, path, conf)


def _redis_findings(ctx, root, live, path, conf):
    host = _host(root, path)
    flavor = "Valkey" if "valkey" in host else "Redis"
    port, tls_port = conf.get("port", "6379"), conf.get("tls-port", "0")
    tls = tls_port not in ("", "0")
    bind = conf.get("bind", "").split()
    bind = [b.lstrip("-") for b in bind]
    # ohne bind: alle Schnittstellen; protected-mode (Standard yes) laesst ohne Passwort nur Loopback zu
    protected = conf.get("protected-mode", "yes").lower() != "no"
    has_pw = "requirepass" in conf or any(re.search(r"(?:^|\s)[>#]", u) for u in conf.get("__users", [])) or \
        "aclfile" in conf
    nonlocal_ = _nonlocal(bind) if bind else not (protected and not has_pw)
    flags = []
    protos = conf.get("tls-protocols", "TLSv1.2 TLSv1.3").split()
    if any(TLS_OLD.match(p) for p in protos):
        flags.append("tls-protocols erlaubt TLS 1.0/1.1: %s" % " ".join(protos))
    if tls:
        flags.append(OPENSSL_DEFAULT_GROUPS)
        if port not in ("", "0"):
            flags.append("Klartext-Port %s zusaetzlich zu tls-port %s offen" % (port, tls_port))
        if conf.get("tls-replication", "no") != "yes":
            flags.append("tls-replication nicht aktiv: Replikation unverschluesselt")
    suites = _resolve_ciphers(ctx, conf.get("tls-ciphers", ""), live) + _split(conf.get("tls-ciphersuites", ""))
    extra = {k: conf[k] for k in sorted(conf) if k.startswith("tls-") and "pass" not in k and "key" not in k}
    extra.update(port=port, bind=" ".join(bind) or "(alle)", **{"protected-mode": conf.get("protected-mode", "yes")})
    a = _proto(ctx, "%s TLS (%s)" % (flavor, host), protocol="tls", path=host, service=flavor,
               suites=suites if tls else [],
               exposed=_running({"redis-server", "valkey-server"}, live) and nonlocal_ and tls, extra=extra)
    if a is not None:
        a["flags"] = a.get("flags", []) + flags
        if not tls:
            if nonlocal_ and port != "0":
                _set_broken(a, "TLS deaktiviert (tls-port 0), Dienst lauscht auf %s: Daten und Passwoerter "
                               "unverschluesselt" % (" ".join(bind) or "allen Schnittstellen"))
            else:
                a["flags"].insert(0, "TLS deaktiviert, nur lokale Verbindungen")
    users = conf.get("__users", [])
    aflags = []
    if "requirepass" in conf or any(re.search(r"(?:^|\s)>", u) for u in users):
        aflags.append("Passwort im Klartext in der Konfigurationsdatei (requirepass bzw. ACL >passwort)")
    if any(re.search(r"(?:^|\s)#", u) for u in users) or "aclfile" in conf:
        aflags.append("ACL-Passwoerter als ungesalzenes SHA-256 gespeichert (schneller Hash)")
    if not has_pw:
        aflags.append("keine Authentisierung konfiguriert (kein requirepass, keine ACL-Benutzer)")
    _cfg(ctx, "%s Authentisierung (%s)" % (flavor, host), path=host, protocol="password-auth", service=flavor,
         details="requirepass: %s; ACL-Benutzer: %d; aclfile: %s" % (
             "gesetzt" if "requirepass" in conf else "nein", len(users), conf.get("aclfile", "-")),
         algorithms=(["{CLEARTEXT}"] if aflags and aflags[0].startswith("Passwort im Klartext") else []) +
         (["{SHA256}"] if has_pw else []), flags=aflags,
         status=None if has_pw else ("broken" if nonlocal_ else "unknown"))


# --------------------------------------------------------------------------- MongoDB
MONGO_CONF = ("etc/mongod.conf", "etc/mongodb.conf", "usr/local/etc/mongod.conf")
MONGO_DEFAULT_MECHS = ["SCRAM-SHA-1", "SCRAM-SHA-256"]


def parse_yaml_paths(text):
    """Einfaches YAML (Block-Mappings, Skalare) in ``a.b.c -> wert``; Listen/Flow-Werte bleiben Rohtext."""
    out, stack = {}, []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        m = re.match(r"^\s*([\w.-]+)\s*:\s*(.*?)\s*$", raw)
        if not m:
            continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        key, val = m.group(1), re.sub(r"\s+#.*$", "", m.group(2)).strip().strip("'\"")
        path = ".".join([k for _, k in stack] + [key])
        if val == "":
            stack.append((indent, key))
        elif val.startswith("{") and val.endswith("}"):
            _flow_map(val, path, out)
        else:
            out[path] = val
    return out


def _flow_map(text, prefix, out):
    """YAML-Flow-Mapping ``{a: 1, b: {c: x}}`` (eine Zeile) in Pfade zerlegen."""
    body, depth, cur, parts = text.strip()[1:-1], 0, "", []
    for ch in body:
        if ch in "{[":
            depth += 1
        elif ch in "}]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    for part in parts:
        m = re.match(r"^\s*([\w.-]+)\s*:\s*(.*?)\s*$", part)
        if not m:
            continue
        key, val = prefix + "." + m.group(1), m.group(2).strip().strip("'\"")
        if val.startswith("{") and val.endswith("}"):
            _flow_map(val, key, out)
        else:
            out[key] = val


def scan_mongodb(ctx, root="/", live=None):
    live = _live(root, live)
    for c in MONGO_CONF:
        p = _j(root, c)
        txt = _read(root, p)
        if txt is None:
            continue
        host = _host(root, p)
        if not re.search(r"(?m)^\s*(net|security|storage|systemLog|setParameter)\s*:", txt):
            ctx.note("MongoDB: %s ist keine YAML-Konfiguration (Format vor 2.6) - nicht ausgewertet" % host)
            continue
        _save(ctx, "mongodb", root, p, txt)
        _mongo_findings(ctx, live, host, parse_yaml_paths(txt))
        return


def _mongo_findings(ctx, live, host, y):
    mode = y.get("net.tls.mode") or {"requireSSL": "requireTLS", "preferSSL": "preferTLS", "allowSSL": "allowTLS",
                                      "disabled": "disabled"}.get(y.get("net.ssl.mode", ""), "disabled")
    tls = mode != "disabled"
    bind_all = y.get("net.bindIpAll", "false").lower() == "true"
    bind = [] if bind_all else [b for b in _addrs(y.get("net.bindIp", "localhost")) if not b.startswith("/")]
    nonlocal_ = bind_all or (bool(bind) and _nonlocal(bind))      # nur Unix-Sockets: lokal
    flags = []
    disabled = y.get("net.tls.disabledProtocols", y.get("net.ssl.disabledProtocols", ""))
    if disabled.strip().lower() == "none":
        flags.append("disabledProtocols: none - TLS 1.0/1.1 wieder erlaubt")
    if mode in ("allowTLS", "preferTLS"):
        flags.append("net.tls.mode %s: unverschluesselte Verbindungen weiterhin erlaubt" % mode)
    if tls:
        flags.append(OPENSSL_DEFAULT_GROUPS)
    suites = _resolve_ciphers(ctx, y.get("setParameter.opensslCipherConfig", ""), live) + \
        _split(y.get("setParameter.opensslCipherSuiteConfig", ""))
    extra = {k: v for k, v in y.items() if k.startswith(("net.tls.", "net.ssl.")) and "Password" not in k}
    extra.update({"net.tls.mode": mode, "net.bindIp": " ".join(bind) or "-"})
    a = _proto(ctx, "MongoDB TLS (%s)" % host, protocol="tls", path=host, service="MongoDB",
               suites=suites if tls else [], exposed=_running({"mongod"}, live) and nonlocal_ and tls, extra=extra)
    if a is not None:
        a["flags"] = a.get("flags", []) + flags
        if not tls:
            if nonlocal_:
                _set_broken(a, "TLS deaktiviert, mongod lauscht auf %s: Daten und Anmeldungen unverschluesselt"
                            % (" ".join(bind) or "allen Schnittstellen"))
            else:
                a["flags"].insert(0, "TLS deaktiviert, nur lokale Verbindungen")
    mechs = [m.strip() for m in y.get("setParameter.authenticationMechanisms", "").strip("[]").split(",")
             if m.strip()] or MONGO_DEFAULT_MECHS
    aflags = []
    if "setParameter.authenticationMechanisms" not in y:
        aflags.append("authenticationMechanisms nicht gesetzt: Standard SCRAM-SHA-1 und SCRAM-SHA-256")
    if y.get("security.authorization", "disabled").lower() != "enabled":
        aflags.append("security.authorization nicht aktiviert: Zugriff ohne Anmeldung")
    au = _cfg(ctx, "MongoDB Authentisierung (%s)" % host, path=host, protocol="password-auth", service="MongoDB",
              details="authenticationMechanisms: %s; authorization: %s" % (
                  ", ".join(mechs), y.get("security.authorization", "disabled")),
              algorithms=_known(mechs), flags=aflags)
    if au is not None and y.get("security.authorization", "disabled").lower() != "enabled" and nonlocal_:
        _set_broken(au, "security.authorization nicht aktiviert und mongod lauscht auf %s: Zugriff ohne Anmeldung"
                    % (" ".join(bind) or "allen Schnittstellen"))


# ---------------------------------------------------------------------------- Einstieg
def scan_appservices(ctx, root="/", live=None):
    for fn in (scan_dovecot, scan_exim, scan_openldap, scan_redis, scan_mongodb):
        try:
            fn(ctx, root, live)
        except Exception as ex:   # ein Dienst darf die anderen nicht abbrechen
            ctx.note("Teilscan %s fehlgeschlagen: %s" % (fn.__name__, ex))
