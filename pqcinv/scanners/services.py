"""Weitere Dienste: Datenbanken (PostgreSQL, MySQL/MariaDB), DNSSEC (BIND, Knot, Unbound,
systemd-resolved), Kubernetes (kubeadm, kubelet, k3s/RKE2) und Kerberos-KDC/Keytabs.

Alle Scanner lesen Konfigurationsdateien unter ``root`` (Standard ``/``) und melden Pfade, wie sie im
gescannten System heissen. Unter einem anderen ``root`` (Image, Fixture-Baum) wird jeder Zugriff ueber
``RootFS`` auf den Baum begrenzt: Symlinks werden relativ zum Root aufgeloest, nur regulaere Dateien gelesen
(0008-container-image-scan). Werkzeuge, die den laufenden Host beschreiben (openssl ciphers, kubelet, k3s),
laufen nur bei ``live=True`` (Standard: ``root == "/"``); ``klist -k -e`` liest nur die begrenzte Datei.

Geheimes Material wird nie ausgegeben:
  * DNSSEC: nur oeffentliche K*.key-Dateien werden gelesen, .private nie.
  * Kerberos-Keytabs: ``klist -k -e`` (Verfahrensnamen), nie ``-K`` (Schluesselbytes).
  * Kubernetes-EncryptionConfiguration: nur im Speicher ausgewertet (Provider-Typ, Schluessellaenge),
    nie nach raw/ kopiert.
  * my.cnf, pg_hba.conf u. a.: Passwortzeilen werden vor dem Kopieren nach raw/ entfernt.
"""
import base64
import binascii
import glob
import json
import os
import re
import stat

from ..classify import classify, worst
from .configs import _proto

MAX_READ = 2 * 1024 * 1024
MAX_INCLUDES = 200      # files per include tree (postgresql.conf, my.cnf, named.conf, sshd_config)
LOOPBACK = {"localhost", "127.0.0.1", "::1", "ip6-localhost", "127.0.1.1"}
TLS_OLD = re.compile(r"^(?:SSLv\d|TLSv?1(?:\.[01])?|TLS1[01]|VersionTLS1[01]|1\.[01])$", re.I)
SECRET_KEY = (r"(?:pass(?:word|wd|phrase)?|secret|token|psk|key[-_]?data|private[-_]?key|api[-_]?key|"
              r"auth[-_]?(?:key|token)|masterauth|credentials?)")
# ganze Zeile:  [- ][--]<name mit Secret-Wort>[=:]|<Leerraum> wert
PASSWORD_LINE = re.compile(r"(?im)^([ \t]*(?:-[ \t]*)?['\"]?-{0,2}[\w.-]*%s[\w.-]*['\"]?(?:[ \t]*[=:]|[ \t]+(?=[\"'\w])))"
                           r"[ \t]*\S.*$" % SECRET_KEY)
# innerhalb einer Zeile:  secret "x";  password=x  --token=x
INLINE_SECRET = re.compile(r"(?i)\b((?:[\w.-]*[-_.])?%s)([ \t]*[=:][ \t]*|[ \t]+)"
                           r"(\"[^\"]*\"|'[^']*'|[^\s;,}=:][^\s;,}]*)" % SECRET_KEY)
URL_USERINFO = re.compile(r"(\b[a-z][\w+.-]*://[^\s:/@'\"]*:)[^\s@/'\"]+@", re.I)
POSTFIX_STATIC = re.compile(r"(\bstatic:[^\s:,]+:)\S+", re.I)
SECRET_NAME = re.compile(r"(?i)^[ \t]*-?[ \t]*name:[ \t]*['\"]?[\w.-]*(?:pass|token|secret|key|credential)[\w.-]*")
BLOCK_SCALAR = re.compile(r"\[entfernt\]$|[:=][ \t]*[|>][-+0-9]*[ \t]*$")


# ------------------------------------------------------------------- Hilfsfunktionen
def _live(root, live):
    return (os.path.abspath(root) == "/") if live is None else live


def _j(root, path):
    """Host-Pfad (absolut) unterhalb von root."""
    return os.path.join(root, path.lstrip("/"))


def _host(root, path):
    """Pfad unterhalb von root -> Host-Pfad."""
    rel = os.path.relpath(os.path.abspath(path), os.path.abspath(root))
    return "/" + ("" if rel == "." else rel)


_FS = {}


def _fs(root):
    from ..rootfs import RootFS
    key = os.path.abspath(root)
    if key not in _FS:
        _FS[key] = RootFS(root)
    return _FS[key]


def _glob(root, *patterns):
    """Sorted host paths (below root) matching root-relative patterns; image mode: confined matching."""
    fs = _fs(root)
    out = []
    for p in patterns:
        if fs.live:
            out += sorted(glob.glob(_j(root, p)))
        else:
            out += [_j(root, g) for g in fs.glob("/" + p.lstrip("/"))]
    return out


def _globh(root, host_pattern):
    """Like _glob for a pattern that already is a host path below root."""
    return _glob(root, _host(root, host_pattern))


def _read(root, path, limit=MAX_READ):
    """Regular file below root (host path, e.g. from _j/_glob); image mode resolves it inside root."""
    fs = _fs(root)
    if fs.live:
        return read_regular(path, limit)
    return fs.read_text(_host(root, path), limit=limit)


def _exists(root, path):
    fs = _fs(root)
    return os.path.exists(path) if fs.live else fs.exists(_host(root, path))


def _isfile(root, path):
    fs = _fs(root)
    return os.path.isfile(path) if fs.live else fs.isfile(_host(root, path))


def _real(root, path):
    """Canonical host path (for de-duplication), resolved inside root in image mode."""
    fs = _fs(root)
    return os.path.realpath(path) if fs.live else _j(root, fs.realpath(_host(root, path)))


def read_regular(path, limit=MAX_READ):
    """Nur regulaere Dateien bis ``limit`` Byte lesen. FIFOs, Geraete (/dev/zero) und Sockets - auch hinter
    Symlinks - werden nicht geoeffnet bzw. sofort verworfen (kein Haengen, kein Speicherueberlauf als root)."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            return None
        data = os.read(fd, limit + 1)
        while len(data) <= limit:
            chunk = os.read(fd, limit + 1 - len(data))
            if not chunk:
                break
            data += chunk
        if len(data) > limit:
            return None
        return data.decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        os.close(fd)



def redact(text):
    """Passwort-/Secret-/Token-Werte entfernen, bevor eine Konfiguration nach raw/ kopiert wird: my.cnf,
    postgresql.conf, TSIG ``secret "..."``, k3s ``token:``/``datastore-endpoint`` (URL-Userinfo), ``--token=``,
    Kubernetes ``name: *PASSWORD*`` + ``value:``, YAML-Blockskalare nach einem Secret-Schluessel, Postfix
    ``static:user:pass``."""
    out, skip_indent, hide_value = [], None, False
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        indent = len(body) - len(body.lstrip())
        if skip_indent is not None:
            if body.strip() and indent > skip_indent:
                continue                       # Inhalt eines Blockskalars (secret: |)
            skip_indent = None
        if hide_value and re.match(r"^[ \t]*value(?:From)?:", body):
            body = re.sub(r"^([ \t]*value:).*$", r"\1 [entfernt]", body)
            hide_value = False
            out.append(body + line[len(line.rstrip("\r\n")):])
            continue
        hide_value = bool(SECRET_NAME.match(body))
        new = URL_USERINFO.sub(r"\1[entfernt]@", body)
        new = POSTFIX_STATIC.sub(r"\1[entfernt]", new)
        new = INLINE_SECRET.sub(r"\1\2[entfernt]", new)
        new = PASSWORD_LINE.sub(r"\1 [entfernt]", new)
        if new != body and BLOCK_SCALAR.search(body.rstrip()) and re.search(r"[|>][-+0-9]*[ \t]*$", body):
            skip_indent = indent
        out.append(new + line[len(line.rstrip("\r\n")):])
    return "".join(out)


def _save(ctx, prefix, root, path, text):
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", _host(root, path).strip("/"))
    ctx.save_raw("configs/services/%s_%s" % (prefix, name), redact(text))


def _running(names, live):
    """Laeuft ein Prozess mit einem dieser Namen (/proc/*/comm)?"""
    if not live:
        return False
    for comm in glob.glob("/proc/[0-9]*/comm"):
        try:
            with open(comm) as f:
                if f.read().strip() in names:
                    return True
        except OSError:
            continue
    return False


def _split(v):
    return [x for x in re.split(r"[\s:,]+", (v or "").strip().strip("'\"")) if x]


def _tls_flags(minver):
    v = (minver or "").strip().strip("'\"")
    return ["TLS-Mindestversion %s erlaubt veraltete Protokolle (TLS 1.0/1.1)" % v] if v and TLS_OLD.match(v) else []


def _resolve_ciphers(ctx, spec, live):
    """Cipher-String (Makros wie HIGH:!aNULL) ueber openssl in Suiten aufloesen; sonst Rohliste."""
    toks = [t for t in re.split(r"[:\s,]+", (spec or "").strip().strip("'\"")) if t]
    if not toks:
        return []
    if live and ctx.have("openssl"):
        out = ctx.run(["openssl", "ciphers", "-v", ":".join(toks)], record=True)
        res = [l.split()[0] for l in out.splitlines() if l.strip() and not l.startswith("Error")]
        if res:
            return res
    return [t for t in toks if not t.startswith(("!", "-", "+", "@")) and t.upper() not in
            ("HIGH", "MEDIUM", "LOW", "DEFAULT", "ALL", "COMPLEMENTOFDEFAULT")]


def _cfg(ctx, name, *, path, protocol, service, details, algorithms, status=None, flags=(), **kw):
    algs = [a for a in algorithms if a and classify(a)]
    st = status or (worst([classify(a)["status"] for a in algs]) if algs else "unknown")
    return ctx.inv.add("config", name, path=path, protocol=protocol, service=service, details=details,
                       status=st, algorithms=algs, flags=list(flags), **kw)


def _set_broken(asset, flag):
    if asset is not None:
        asset["status"] = "broken"
        asset["flags"] = [flag] + asset.get("flags", [])


def _add_flags(asset, flags):
    if asset is not None and flags:
        asset["flags"] = asset.get("flags", []) + [f for f in flags if f not in asset.get("flags", [])]


# ------------------------------------------------------------------------ PostgreSQL
PG_CONF = ("etc/postgresql/*/*/postgresql.conf", "etc/postgresql/postgresql.conf",
           "var/lib/pgsql/data/postgresql.conf", "var/lib/pgsql/*/data/postgresql.conf",
           "var/lib/postgres/data/postgresql.conf", "var/lib/postgresql/data/postgresql.conf",
           "var/lib/postgresql/*/data/postgresql.conf")


def parse_pg_conf(path, root, conf=None, depth=0, seen=None):
    """postgresql.conf inkl. include, include_if_exists, include_dir. Letzte Zuweisung gewinnt.
    Jede Datei hoechstens einmal, hoechstens MAX_INCLUDES Dateien (Include-Fan-out aus einem Image, 0008)."""
    conf = {} if conf is None else conf
    seen = set() if seen is None else seen
    real = _real(root, path)
    if depth > 10 or real in seen or len(seen) >= MAX_INCLUDES:
        return conf
    seen.add(real)
    txt = _read(root, path)
    if txt is None:
        return conf
    for line in txt.splitlines():
        m = re.match(r"^\s*([A-Za-z_][\w.]*)\s*(?:=\s*|\s+)('(?:[^']|'')*'|[^#\s]+)?", line)
        if not m:
            continue
        k, v = m.group(1).lower(), (m.group(2) or "")
        if v.startswith("'"):
            v = v[1:-1].replace("''", "'")
        if k in ("include", "include_if_exists", "include_dir"):
            target = v if v.startswith("/") else os.path.join(os.path.dirname(_host(root, path)), v)
            target = _j(root, target)
            if k == "include_dir":
                for f in _globh(root, os.path.join(target, "*.conf")):
                    parse_pg_conf(f, root, conf, depth + 1, seen)
            else:
                parse_pg_conf(target, root, conf, depth + 1, seen)
            continue
        conf[k] = v
    return conf


def _pg_version(root, conf_path, conf):
    m = re.search(r"/etc/postgresql/(\d+(?:\.\d+)?)/", _host(root, conf_path))
    candidates = [os.path.dirname(conf_path)]
    if conf.get("data_directory"):
        candidates.insert(0, _j(root, conf["data_directory"]))
    for d in candidates:
        v = (_read(root, os.path.join(d, "PG_VERSION")) or "").strip()
        if re.match(r"^\d+(\.\d+)?$", v):
            return v
    return m.group(1) if m else ""


def _major(v):
    try:
        return int(str(v).split(".")[0])
    except ValueError:
        return 0


def parse_pg_hba(text):
    """Liefert [(typ, methode, adresse)] aus pg_hba.conf (adresse "" bei local)."""
    out = []
    for line in text.splitlines():
        f = line.split("#", 1)[0].split()
        if not f or f[0].startswith("include"):
            continue
        t = f[0].lower()
        if t == "local" and len(f) >= 4:
            out.append((t, f[3].lower(), ""))
        elif t.startswith("host") and len(f) >= 5:
            i = 4
            if "/" not in f[3] and re.match(r"^\d+\.\d+\.\d+\.\d+$", f[4]) and len(f) >= 6:
                i = 5          # Adresse + separate Netzmaske
            out.append((t, f[i].lower(), f[3].lower()))
    return out


def scan_postgresql(ctx, root="/", live=None):
    live = _live(root, live)
    seen = set()
    for conf_path in _glob(root, *PG_CONF):
        real = _real(root, conf_path)
        if real in seen:
            continue
        seen.add(real)
        conf = parse_pg_conf(conf_path, root)
        txt = _read(root, conf_path) or ""
        _save(ctx, "postgresql", root, conf_path, txt)
        host = _host(root, conf_path)
        ver = _pg_version(root, conf_path, conf)
        major = _major(ver)
        label = "PostgreSQL%s" % (" " + ver if ver else "")
        ssl_on = conf.get("ssl", "off").lower() in ("on", "true", "yes", "1")
        listen = [x.strip() for x in conf.get("listen_addresses", "localhost").split(",") if x.strip()]
        nonlocal_ = any(x not in LOOPBACK for x in listen)
        running = _running({"postgres", "postmaster"}, live)
        flags, extra = [], {"postgresql_version": ver, "listen_addresses": listen,
                            "ssl": "on" if ssl_on else "off"}
        groups_raw = conf.get("ssl_groups") or conf.get("ssl_ecdh_curve")
        if groups_raw and major and major < 18 and len(_split(groups_raw)) == 1 and \
                classify(groups_raw.strip()) and classify(groups_raw.strip())["status"] in ("hybrid", "safe"):
            kex = []
            flags.append("ssl_ecdh_curve=%s ungueltig: PostgreSQL < 18 akzeptiert nur eine klassische Kurve "
                         "(TLS startet so nicht)" % groups_raw.strip())
        elif groups_raw:
            kex = _split(groups_raw)
        elif major >= 18:
            kex, extra["kex_source"] = ["X25519", "prime256v1"], "Standard ssl_groups (PostgreSQL >= 18)"
        elif major:
            kex, extra["kex_source"] = ["prime256v1"], "Standard ssl_ecdh_curve (PostgreSQL < 18, nur eine Kurve)"
        else:
            kex = []
            flags.append("PostgreSQL-Version unbekannt: TLS-Gruppen nicht ermittelbar (Standard <18: prime256v1)")
        if major and major < 18 and not groups_raw:
            flags.append("PostgreSQL < 18 akzeptiert nur eine Kurve (ssl_ecdh_curve): kein PQ-Hybrid "
                         "moeglich, Upgrade auf >= 18 mit ssl_groups einplanen")
        # Standard: ab 13 TLSv1.2, in 12 TLSv1; vor 12 gibt es keine Einstellung (alle Versionen erlaubt)
        minver = conf.get("ssl_min_protocol_version",
                          "TLSv1.2" if major >= 13 or not major else "TLSv1" if major == 12 else "")
        flags += _tls_flags(minver)
        if major and major < 12 and ssl_on:
            flags.append("PostgreSQL < 12: keine TLS-Mindestversion einstellbar (TLS 1.0/1.1 moeglich)")
        extra["ssl_min_protocol_version"] = minver
        for k in ("ssl_cert_file", "ssl_key_file", "ssl_ca_file"):
            if conf.get(k):
                extra[k] = conf[k]
        suites = []
        if ssl_on:
            suites = _resolve_ciphers(ctx, conf.get("ssl_ciphers", "HIGH:MEDIUM:+3DES:!aNULL"), live)
            suites += [s for s in _split(conf.get("ssl_tls13_ciphers", "")) if s not in suites]
        a = _proto(ctx, "%s TLS (%s)" % (label, host), protocol="tls", path=host, service="PostgreSQL",
                   kex=kex if ssl_on else [], suites=suites, exposed=running and nonlocal_ and ssl_on, extra=extra)
        if a is not None:
            a["flags"] = a.get("flags", []) + flags
            if not ssl_on:
                if nonlocal_:
                    _set_broken(a, "TLS deaktiviert (ssl = off), Dienst lauscht auf %s: Verbindungen und "
                                   "Passwoerter unverschluesselt" % ", ".join(listen))
                    a["exposed"] = running
                else:
                    a["flags"].insert(0, "TLS deaktiviert (ssl = off), nur lokale Verbindungen")

        # Authentisierung: password_encryption + pg_hba.conf
        hba_path = _j(root, conf["hba_file"]) if conf.get("hba_file") else \
            os.path.join(os.path.dirname(conf_path), "pg_hba.conf")
        hba_txt = _read(root, hba_path)
        pwenc = conf.get("password_encryption", "scram-sha-256" if major >= 14 else ("md5" if major else ""))
        if pwenc.lower() in ("on", "true"):
            pwenc = "md5"
        methods, algs, aflags, status = {}, [], [], None
        if hba_txt is not None and os.path.basename(hba_path).startswith("pg_hba"):
            # hba_file kann vom (nicht-root) Datenbankbenutzer auf beliebige Dateien zeigen: nur pg_hba* kopieren
            _save(ctx, "postgresql", root, hba_path, hba_txt)
        elif hba_txt is not None:
            ctx.note("PostgreSQL: hba_file %s hat keinen pg_hba-Namen - nicht nach raw/ kopiert" % _host(root, hba_path))
        if hba_txt is not None:
            for t, m, addr in parse_pg_hba(hba_txt):
                methods["%s/%s" % (t, m)] = methods.get("%s/%s" % (t, m), 0) + 1
                loop = t == "local" or addr in ("127.0.0.1/32", "::1/128", "localhost", "samehost")
                if m == "md5":
                    # SCRAM gibt es erst ab PostgreSQL 10; nur bei bekanntem SCRAM-Speicherformat nicht MD5
                    if pwenc.lower() != "scram-sha-256" or not major or major < 10:
                        algs.append("MD5")
                    else:
                        algs.append("SCRAM-SHA-256")
                        aflags.append("pg_hba-Methode md5: bei SCRAM-Passwoertern wird SCRAM verwendet, "
                                      "auf scram-sha-256 umstellen")
                elif m == "scram-sha-256":
                    algs.append("SCRAM-SHA-256")
                elif m in ("password", "ldap", "pam", "radius", "bsd"):
                    # Klartextpasswort an den Server; host erlaubt auch Verbindungen ohne TLS
                    if t in ("hostssl", "local") or loop:
                        aflags.append("Methode %s (%s): Klartextpasswort, nur durch %s geschuetzt"
                                      % (m, t, "TLS" if t == "hostssl" else "lokale Verbindung"))
                        status = worst([status, "legacy"]) if status else "legacy"
                    else:
                        status = "broken"
                        aflags.append("Methode %s ueber %s: Klartextpasswort, Verbindung ohne TLS moeglich" % (m, t))
                elif m == "trust" and not loop:
                    status = "broken"
                    aflags.append("Methode trust fuer Netzwerkverbindungen (%s): keine Authentisierung" % addr)
        if pwenc:
            algs.insert(0, {"md5": "MD5", "scram-sha-256": "SCRAM-SHA-256"}.get(pwenc.lower(), pwenc))
        if algs or methods:
            st = status
            cls = [classify(x)["status"] for x in algs if classify(x)]
            if cls:
                st = worst(cls + ([status] if status else []))
            if "MD5" in algs:
                aflags.insert(0, "MD5-Passwortverfahren (password_encryption/md5): " +
                              "auf scram-sha-256 migrieren")
            _cfg(ctx, "%s Authentisierung (%s)" % (label, host), path=_host(root, hba_path) if hba_txt is not None
                 else host, protocol="password-auth", service="PostgreSQL",
                 details="password_encryption=%s; pg_hba: %s" % (pwenc or "?", ", ".join(
                     "%s: %d" % kv for kv in sorted(methods.items())) or "nicht lesbar"),
                 algorithms=sorted(set(algs)), status=st, flags=aflags)
        if hba_txt is None:
            ctx.note("PostgreSQL: pg_hba.conf zu %s nicht lesbar (Root noetig?)" % host)


# --------------------------------------------------------------------- MySQL / MariaDB
MY_TOP = ("etc/my.cnf", "etc/mysql/my.cnf")
MY_DIRS = ("etc/my.cnf.d", "etc/mysql/conf.d", "etc/mysql/mariadb.conf.d", "etc/mysql/mysql.conf.d")
SERVER_SECTIONS = re.compile(r"^(mysqld|server|client-server|mariadb|mariadbd|mysqld-[\d.]+|mariadb-[\d.]+|"
                             r"mariadbd-[\d.]+|galera|mysqld_multi)$")


def parse_my_cnf(path, root, state=None, depth=0):
    """Server-Abschnitte einer my.cnf-Struktur (inkl. !include/!includedir). Liefert (werte, dateien)."""
    if state is None:
        state = ({}, [], set())
    conf, files, seen = state
    real = _real(root, path)
    txt = _read(root, path)
    if txt is None or real in seen or depth > 10:
        return state
    seen.add(real)
    files.append((path, txt))
    section = ""
    for line in txt.splitlines():
        s = line.strip()
        if not s or s[0] in "#;":
            continue
        m = re.match(r"^!include(dir)?\s+(\S+)", s)
        if m:
            target = _j(root, m.group(2))
            if m.group(1):
                for f in _globh(root, os.path.join(target, "*.cnf")):
                    parse_my_cnf(f, root, state, depth + 1)
            else:
                parse_my_cnf(target, root, state, depth + 1)
            continue
        m = re.match(r"^\[([^\]]+)\]", s)
        if m:
            section = m.group(1).strip().lower()
            if section in ("mariadb", "mariadbd") or section.startswith(("mariadb-", "mariadbd-")):
                conf["__mariadb_section"] = "1"
            continue
        if not SERVER_SECTIONS.match(section):
            continue
        k, _, v = s.partition("=")
        k = k.strip().lower().replace("-", "_")
        if k.startswith("loose_"):
            k = k[6:]
        v = re.split(r"\s+#", v.strip(), maxsplit=1)[0].strip().strip("'\"") if _ else "1"
        if k in ("skip_ssl", "disable_ssl"):          # letzte Angabe gewinnt: als ssl=0 fuehren
            k, v = "ssl", "0" if v.lower() not in ("0", "off", "false") else "1"
        conf[k] = v
    return state


def scan_mysql(ctx, root="/", live=None):
    live = _live(root, live)
    tops = [p for p in _glob(root, *MY_TOP) if _isfile(root, p)]
    state = None
    for p in tops:
        state = parse_my_cnf(p, root, state)
    if not tops:      # keine Hauptdatei: Verzeichnisse direkt lesen
        for d in MY_DIRS:
            for f in _glob(root, d + "/*.cnf"):
                state = parse_my_cnf(f, root, state)
    if state is None:
        return
    conf, files, _ = state
    for path, txt in files:
        _save(ctx, "mysql", root, path, txt)
    mariadb = bool(conf.get("__mariadb_section")) or bool(_glob(root, "etc/mysql/mariadb.conf.d")) or \
        any(_exists(root, _j(root, b)) for b in ("usr/sbin/mariadbd", "usr/bin/mariadbd", "usr/libexec/mariadbd"))
    mysql_bin = any(_exists(root, _j(root, b)) for b in ("usr/sbin/mysqld", "usr/bin/mysqld", "usr/libexec/mysqld"))
    server_keys = [k for k in conf if not k.startswith("__")]
    if not (server_keys or mariadb or mysql_bin):
        return              # nur Client-Konfiguration
    flavor = "MariaDB" if mariadb else "MySQL"
    main = _host(root, files[0][0]) if files else "/etc/my.cnf"
    disabled = conf.get("ssl", "1").lower() in ("0", "off", "false") or \
        conf.get("have_ssl", "").lower() == "disabled" or ("tls_version" in conf and not conf["tls_version"].strip())
    bind = [x.strip() for x in conf.get("bind_address", "*").split(",") if x.strip()]
    nonlocal_ = any(x not in LOOPBACK for x in bind)
    running = _running({"mysqld", "mariadbd"}, live)
    flags = []
    kex = _split(conf.get("tls_kex", ""))
    extra = {k: conf[k] for k in ("tls_version", "ssl_cert", "ssl_ca", "ssl_cipher", "tls_ciphersuites",
                                  "require_secure_transport", "tls_kex", "force_pqc", "bind_address")
             if k in conf}
    if not kex and not disabled:
        flags.append("TLS-Gruppen nicht konfiguriert: OpenSSL-Standard der Bibliothek (mit OpenSSL >= 3.5 "
                     "X25519MLKEM768) - siehe OpenSSL-Systemrichtlinie bzw. Live-Handshake")
    tv = _split(conf.get("tls_version", ""))
    if any(TLS_OLD.match(v) for v in tv):
        flags.append("tls_version erlaubt TLS 1.0/1.1: %s" % ", ".join(tv))
    if mariadb and not disabled and not conf.get("ssl_cert"):
        flags.append("kein ssl_cert konfiguriert: MariaDB < 11.4 bietet dann kein TLS an (ab 11.4 automatisches "
                     "Zertifikat) - Version und have_ssl pruefen")
    if conf.get("force_pqc", "").lower() in ("1", "on", "true"):
        flags.append("force_pqc aktiv: nur PQC-Gruppen erlaubt")
    if conf.get("require_secure_transport", "").lower() not in ("1", "on", "true") and not disabled:
        flags.append("require_secure_transport nicht gesetzt: unverschluesselte Verbindungen erlaubt")
    suites = _resolve_ciphers(ctx, conf.get("ssl_cipher", ""), live) + _split(conf.get("tls_ciphersuites", ""))
    a = _proto(ctx, "%s TLS (%s)" % (flavor, main), protocol="tls", path=main, service=flavor,
               kex=[] if disabled else kex, suites=[] if disabled else suites,
               exposed=running and nonlocal_ and not disabled, extra=extra)
    if a is not None:
        a["flags"] = a.get("flags", []) + flags
        if disabled:
            if nonlocal_:
                _set_broken(a, "TLS deaktiviert, Dienst lauscht auf %s: Verbindungen und Passwoerter "
                               "unverschluesselt" % ", ".join(bind))
                a["exposed"] = running
            else:
                a["flags"].insert(0, "TLS deaktiviert, nur lokale Verbindungen")

    plugin = conf.get("default_authentication_plugin", "")
    if not plugin and conf.get("authentication_policy"):
        plugin = conf["authentication_policy"].split(",")[0].strip().strip("*") or ""
    if plugin:
        _cfg(ctx, "%s Authentisierung (%s)" % (flavor, main), path=main, protocol="password-auth", service=flavor,
             details="Standard-Authentisierungsplugin: %s" % plugin, algorithms=[plugin])
    else:
        # nicht konfiguriert: Standard nur als Hinweis, Einstufung erst mit dem Plugin je Benutzer (Datenbank)
        default = "mysql_native_password (SHA-1)" if mariadb else "caching_sha2_password"
        _cfg(ctx, "%s Authentisierung (%s)" % (flavor, main), path=main, protocol="password-auth", service=flavor,
             details="Standard-Authentisierungsplugin nicht konfiguriert (%s-Standard: %s)" % (flavor, default),
             algorithms=[], flags=["Plugin je Benutzer in der Datenbank pruefen (mysql.user / mysql.global_priv)%s"
                                   % (": MariaDB-Standard mysql_native_password ist SHA-1-basiert" if mariadb else "")])


# --------------------------------------------------------------------------- DNSSEC
DNSSEC_ALGS = {1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1",
               8: "RSASHA256", 10: "RSASHA512", 12: "ECC-GOST", 13: "ECDSAP256SHA256",
               14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448"}
RSA_ALGS = (1, 5, 7, 8, 10)
KEY_DIRS = ("etc/bind", "etc/bind/keys", "var/cache/bind", "var/lib/bind", "var/named", "var/named/dynamic",
            "var/named/keys", "etc/named", "var/lib/named", "var/lib/named/dyn")
BIND_CONF = ("etc/bind/named.conf", "etc/named.conf", "etc/named/named.conf")


def dnssec_alg(n):
    try:
        n = int(n)
    except (TypeError, ValueError):
        return str(n).upper()
    return DNSSEC_ALGS.get(n, "DNSSEC-Algorithmus %d" % n)


def rsa_bits(b64):
    """Modulusgroesse eines RSA-DNSKEY (RFC 3110) aus dem oeffentlichen Schluessel."""
    try:
        raw = base64.b64decode(re.sub(r"\s+", "", b64), validate=False)
    except (binascii.Error, ValueError):
        return None
    if not raw:
        return None
    if raw[0] == 0:
        if len(raw) < 3:
            return None
        elen, off = int.from_bytes(raw[1:3], "big"), 3
    else:
        elen, off = raw[0], 1
    mod = raw[off + elen:]
    mod = mod.lstrip(b"\0")
    return len(mod) * 8 if mod else None


def _alg_list(num, pub=None):
    name = dnssec_alg(num)
    algs = [name]
    if pub and int(num) in RSA_ALGS:
        b = rsa_bits(pub)
        if b:
            algs.append("RSA-%d" % b)
    return algs


def strip_named_comments(text):
    """// # /* */ Kommentare ausserhalb von Anfuehrungszeichen entfernen (Base64 kann // enthalten)."""
    out, i, n, q = [], 0, len(text), False
    while i < n:
        c = text[i]
        if q:
            out.append(c)
            if c == '"':
                q = False
            i += 1
        elif c == '"':
            q = True
            out.append(c)
            i += 1
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif c == "#" or text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def parse_named_conf(path, root, acc=None, depth=0):
    """named.conf inkl. include "...";  -> [(pfad, text)]"""
    acc = [] if acc is None else acc
    txt = _read(root, path)
    if txt is None or depth > 10 or any(_real(root, p) == _real(root, path) for p, _ in acc):
        return acc
    acc.append((path, txt))
    clean = strip_named_comments(txt)
    for inc in re.findall(r'(?m)^\s*include\s+"([^"]+)"\s*;', clean):
        target = inc if inc.startswith("/") else os.path.join(os.path.dirname(_host(root, path)), inc)
        parse_named_conf(_j(root, target), root, acc, depth + 1)
    return acc


def _blocks(text, keyword, spans=False):
    """Inhalte von  keyword "name" { ... };  mit Klammerzaehlung -> [(name, body)] (bzw. Spannen)."""
    out = []
    for m in re.finditer(r'\b%s\s+"?([^"\s{;]+)"?\s*(?:\w+\s*)?\{' % keyword, text):
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        out.append((m.start(), i) if spans else (m.group(1), text[m.end():i - 1]))
    return out


def _without_blocks(text, keyword):
    for a, b in reversed(_blocks(text, keyword, spans=True)):
        text = text[:a] + text[b:]
    return text


def scan_bind(ctx, root="/"):
    files = []
    for c in BIND_CONF:
        if _isfile(root, _j(root, c)):
            files = parse_named_conf(_j(root, c), root, files)
    text = ""
    for p, t in files:
        _save(ctx, "bind", root, p, t)
        text += "\n" + strip_named_comments(t)
    main = _host(root, files[0][0]) if files else ""
    if files:
        # Signier-Richtlinien
        policies = {}
        for name, body in _blocks(text, "dnssec-policy"):
            algs = []
            for role, alg, size in re.findall(r"\b(ksk|zsk|csk)\b[^;]*?\balgorithm\s+([\w-]+)(?:\s+(\d+))?", body):
                algs.append((role, alg, size))
            policies[name] = algs
        used = {}
        for zone, body in _blocks(text, "zone"):
            m = re.search(r"\bdnssec-policy\s+\"?([\w.-]+)\"?\s*;", body)
            if m:
                used.setdefault(m.group(1), []).append(zone)
        m = re.search(r"\bdnssec-policy\s+\"?([\w.-]+)\"?\s*;",
                      _without_blocks(_without_blocks(text, "zone"), "view"))
        if m:   # in options: gilt fuer alle Zonen ohne eigene Richtlinie
            used.setdefault(m.group(1), []).append("(options)")
        if "default" in used and "default" not in policies:
            policies["default"] = [("csk", "ecdsap256sha256", "")]
        for name in sorted(set(policies) | set(used)):
            keys = policies.get(name)
            if keys is None:
                if name in ("none", "insecure"):
                    continue
                keys = []
            algs = []
            for _, alg, size in keys:
                name_ = dnssec_alg(alg) if alg.isdigit() else alg.upper()
                algs.append(name_)
                if size and name_.startswith("RSA"):
                    algs.append("RSA-%s" % size)
            _cfg(ctx, "DNSSEC-Richtlinie %s (BIND)" % name, path=main, protocol="dnssec", service="BIND",
                 details="Schluessel: %s; Zonen: %s" % (
                     ", ".join("%s %s%s" % (r.upper(), a, " " + s if s else "") for r, a, s in keys) or "?",
                     ", ".join(used.get(name, [])) or "keine"),
                 algorithms=algs)
        # Validierung
        m = re.search(r"\bdnssec-validation\s+(\w+)\s*;", text)
        val = m.group(1).lower() if m else "auto (Standard)"
        anchors = re.findall(r"(?:initial|static)-key\s+\d+\s+\d+\s+(\d+)\s+\"([^\"]+)\"", text)
        anchors += [(a, None) for a in re.findall(r"(?:initial|static)-ds\s+\d+\s+(\d+)\s+\d+", text)]
        if not val.startswith("no"):
            algs = []
            if anchors:
                for num, pub in anchors:
                    algs += _alg_list(num, pub)
            elif val.startswith("auto"):
                algs = ["RSASHA256", "RSA-2048"]     # eingebauter Root-KSK (bind.keys)
            _cfg(ctx, "DNSSEC-Validierung (BIND)", path=main, protocol="dnssec", service="BIND",
                 details="dnssec-validation %s; Vertrauensanker: %s" % (
                     val, "konfiguriert" if anchors else "eingebauter Root-KSK" if val.startswith("auto") else "?"),
                 algorithms=algs, ca_store=True,
                 flags=["Vertrauensanker der Root-Zone (RSA): Migration durch IANA/Root-Zone-Betreiber"]
                 if algs else [])
    # Schluesseldateien (nur oeffentliche .key, nie .private)
    dirs = list(KEY_DIRS) + [d.lstrip("/") for d in re.findall(r'\bkey-directory\s+"([^"]+)"', text)]
    seen = set()
    for d in dirs:
        for kf in _glob(root, d + "/K*.key"):
            m = re.match(r"^K(.+?)\.?\+(\d{3})\+(\d{5})\.key$", os.path.basename(kf))
            if not m or _real(root, kf) in seen:
                continue
            seen.add(_real(root, kf))
            zone, num, tag = m.group(1).rstrip(".") or ".", int(m.group(2)), m.group(3)
            if num not in DNSSEC_ALGS and num >= 100:      # TSIG-Schluessel (157, 161-165), kein DNSSEC
                continue
            body = _read(root, kf) or ""
            km = re.search(r"\bDNSKEY\s+(\d+)\s+3\s+(\d+)\s+([A-Za-z0-9+/=\s()]+)", body)
            flags_ = int(km.group(1)) if km else 0
            role = "KSK" if flags_ & 1 else "ZSK" if km else "?"
            pub = re.sub(r"[()\s]", "", km.group(3)) if km else None
            _cfg(ctx, "DNSSEC-Schluessel %s %s (Key-Tag %s)" % (zone, role, tag), path=_host(root, kf),
                 protocol="dnssec", service="BIND",
                 details="Zone %s, %s (Flags %s), %s" % (zone, role, flags_ or "?", dnssec_alg(num)),
                 algorithms=_alg_list(num, pub))


def scan_knot(ctx, root="/"):
    p = _j(root, "etc/knot/knot.conf")
    txt = _read(root, p)
    if txt is None:
        return
    _save(ctx, "knot", root, p, txt)
    # nur der Abschnitt policy: (key: enthaelt TSIG-Algorithmen wie hmac-sha256)
    sections = re.split(r"(?m)^(?=[A-Za-z][\w-]*:\s*$)", txt)
    policy = "".join(sec for sec in sections if re.match(r"policy:[ \t]*(?:\n|$)", sec))
    algs = re.findall(r"(?m)^\s*algorithm:\s*([\w-]+)", policy)
    signing = re.search(r"(?m)^\s*dnssec-signing:\s*(on|true)", txt)
    if not (algs or signing):
        return
    if signing and not algs:
        algs = ["ecdsap256sha256"]       # Knot-Standardrichtlinie
    sizes = re.findall(r"(?m)^\s*(?:ksk|zsk)-size:\s*(\d+)", policy)
    out = [a.upper() for a in algs] + (["RSA-%s" % min(int(s) for s in sizes)]
                                        if sizes and any(a.lower().startswith("rsa") for a in algs) else [])
    _cfg(ctx, "DNSSEC-Richtlinie (Knot DNS)", path="/etc/knot/knot.conf", protocol="dnssec", service="Knot DNS",
         details="Algorithmen: %s; Signierung: %s" % (", ".join(sorted(set(algs))), "an" if signing else "?"),
         algorithms=out)


def _anchor_algs(text):
    algs, desc = [], []
    for tag, num in re.findall(r"\bDS\s+(\d+)\s+(\d+)\s+\d+\s+[0-9A-Fa-f]", text):
        algs.append(dnssec_alg(num))
        desc.append("DS Key-Tag %s %s" % (tag, dnssec_alg(num)))
    for fl, num, pub in re.findall(r"\bDNSKEY\s+(\d+)\s+3\s+(\d+)\s+([A-Za-z0-9+/=]+)", text):
        if int(fl) & 1:
            algs += _alg_list(num, pub)
            desc.append("DNSKEY KSK %s" % dnssec_alg(num))
    return algs, desc


def scan_unbound(ctx, root="/"):
    conf = _j(root, "etc/unbound/unbound.conf")
    files, todo, queued = [], [conf], {conf}
    while todo and len(files) < 50:
        p = todo.pop(0)
        t = _read(root, p)
        if t is None:
            continue
        files.append((p, t))
        for inc in list(dict.fromkeys(re.findall(r'(?m)^\s*include(?:-toplevel)?:\s*"?([^"\s]+)"?', t)))[:MAX_INCLUDES]:
            for g in _glob(root, inc):
                if g not in queued:
                    queued.add(g)
                    todo.append(g)
    if not files:
        return
    text = "\n".join(re.sub(r"(?m)#.*$", "", t) for _, t in files)
    for p, t in files:
        _save(ctx, "unbound", root, p, t)
    anchor_files = re.findall(r'(?m)^\s*(?:auto-trust-anchor-file|trust-anchor-file):\s*"?([^"\s]+)"?', text)
    inline = "\n".join(re.findall(r'(?m)^\s*trust-anchor:\s*"([^"]+)"', text))
    algs, desc = _anchor_algs(inline)
    for af in anchor_files:
        txt = _read(root, _j(root, af))
        if txt is None:      # wird erst beim Start aus dns-root-data angelegt
            txt = _read(root, _j(root, "usr/share/dns/root.key"))
            if txt is not None:
                desc.append("%s fehlt, Vorlage /usr/share/dns/root.key" % af)
        a2, d2 = _anchor_algs(txt or "")
        algs += a2
        desc += d2
    validator = re.search(r'(?m)^\s*module-config:\s*"?([^"\n]+)', text)
    active = bool(anchor_files or inline) and not (validator and "validator" not in validator.group(1))
    if not (anchor_files or inline or validator):
        return
    _cfg(ctx, "DNSSEC-Validierung (Unbound)", path="/etc/unbound/unbound.conf", protocol="dnssec",
         service="Unbound", details="Validierung %s; Vertrauensanker: %s" % (
             "aktiv" if active else "nicht aktiv", "; ".join(desc) or ", ".join(anchor_files) or "keiner"),
         algorithms=sorted(set(algs)) if active else [], ca_store=True)


def scan_resolved(ctx, root="/"):
    files = _glob(root, "etc/systemd/resolved.conf", "etc/systemd/resolved.conf.d/*.conf")
    val = ""
    for f in files:
        for m in re.findall(r"(?m)^[ \t]*DNSSEC[ \t]*=[ \t]*(\S*)", _read(root, f) or ""):
            val = m
    if not files:
        return
    on = val.lower() in ("yes", "true", "1", "allow-downgrade")
    _cfg(ctx, "DNSSEC-Validierung (systemd-resolved)", path="/etc/systemd/resolved.conf", protocol="dnssec",
         service="systemd-resolved", details="DNSSEC=%s" % (val or "Standard (Build-abhaengig, meist no)"),
         algorithms=["RSASHA256", "RSA-2048"] if on else [], ca_store=True,
         flags=[] if on else ["DNSSEC-Validierung aus: DNS-Antworten unauthentisiert"] if val else [])


def scan_dnssec(ctx, root="/"):
    for fn in (scan_bind, scan_knot, scan_unbound, scan_resolved):
        fn(ctx, root)


# ------------------------------------------------------------------------ Kubernetes
GO_CURVES = ["X25519", "P-256", "P-384", "P-521"]


def go_default_kex(k8s_version, godebug=""):
    """Go-Standard-Schluesselaustausch (Config.CurvePreferences nil) je Kubernetes-Version.

    Kubernetes >= 1.33: Go >= 1.24 -> X25519MLKEM768; 1.32: Go 1.23 -> X25519Kyber768Draft00.
    Quelle: kubernetes.dev/blog/2025/07/18/pqc-in-k8s/.
    """
    m = re.match(r"v?(\d+)\.(\d+)", k8s_version or "")
    if not m:
        return []
    v = (int(m.group(1)), int(m.group(2)))
    g = (godebug or "").replace(" ", "")
    if v >= (1, 33) and "tlsmlkem=0" not in g:
        return ["X25519MLKEM768"] + GO_CURVES
    if v == (1, 32) and "tlskyber=0" not in g:
        return ["X25519Kyber768Draft00"] + GO_CURVES
    return list(GO_CURVES)


def parse_manifest(text):
    """kubeadm Static-Pod-Manifest: Image-Version, --flags, GODEBUG."""
    img = re.search(r"(?m)^\s*-?\s*image:\s*['\"]?\S*?/?([\w-]+):v?(\d+\.\d+(?:\.\d+)?)", text)
    flags = {}
    for k, v in re.findall(r"(?m)^\s*-\s*['\"]?--([\w-]+)(?:=([^'\"\n]*))?['\"]?\s*$", text):
        flags[k] = v.strip()
    gd = re.search(r"(?ms)name:\s*['\"]?GODEBUG['\"]?\s*\n\s*value:\s*['\"]?([^'\"\n]*)", text)
    return {"component": img.group(1) if img else "", "version": img.group(2) if img else "",
            "flags": flags, "godebug": gd.group(1).strip() if gd else ""}


def _yaml_list(text, key):
    """Werte einer einfachen YAML-Liste  key: [a, b]  oder  key:\\n - a"""
    m = re.search(r"(?m)^\s*%s:\s*\[([^\]]*)\]" % re.escape(key), text)
    if m:
        return [a or b or c.strip() for a, b, c in re.findall(r'"([^"]*)"|\'([^\']*)\'|([^,\s][^,]*)', m.group(1))]
    m = re.search(r"(?m)^\s*%s:\s*\n((?:[ \t]*-[ \t]*.+(?:\n|$))+)" % re.escape(key), text)
    if m:
        return [re.sub(r"\s+#.*$", "", x).strip().strip("'\"") for x in re.findall(r"(?m)^\s*-\s*(.+)$", m.group(1))]
    return []


def _yaml_scalar(text, key):
    m = re.search(r"(?m)^\s*%s:\s*['\"]?([^'\"\n#]+)" % re.escape(key), text)
    return m.group(1).strip() if m else ""


def _key_len(secret):
    try:
        return len(base64.b64decode(secret.strip().strip("'\""), validate=True))
    except (binascii.Error, ValueError):
        return 0


PROVIDERS = ("aescbc", "aesgcm", "secretbox", "kms", "identity")


def parse_encryption_config(text):
    """EncryptionConfiguration (YAML oder JSON) -> [(ressourcen, [(provider, name, keylen, apiVersion)])].

    Schluesselwerte werden nur fuer die Laenge dekodiert und nicht zurueckgegeben.
    """
    out = []
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if isinstance(data, dict):
        for r in data.get("resources", []) or []:
            provs = []
            for p in r.get("providers", []) or []:
                for t, body in p.items():
                    if t not in PROVIDERS:
                        continue
                    body = body or {}
                    keys = body.get("keys") or []
                    kl = _key_len(keys[0].get("secret", "")) if keys and isinstance(keys[0], dict) else 0
                    provs.append((t, (keys[0].get("name") if keys else body.get("name")) or "",
                                  kl, body.get("apiVersion", "")))
            out.append((r.get("resources") or [], provs))
        return out
    text = "\n".join(re.sub(r"(^|\s)#.*$", "", line) for line in text.splitlines())
    blocks = re.split(r"(?m)^\s*-\s*resources:", text)[1:]
    for b in blocks:
        res_part, _, prov_part = b.partition("providers:")
        flow = re.match(r"\s*\[([^\]]*)\]", res_part)
        resources = re.findall(r"[\w.*-]+", flow.group(1)) if flow else \
            re.findall(r"(?m)^\s*-\s*['\"]?([\w.*-]+)['\"]?\s*$", res_part)
        provs = []
        chunks = re.split(r"(?m)^\s*-\s*(%s):\s*(?:\{\})?\s*$" % "|".join(PROVIDERS), prov_part)
        for i in range(1, len(chunks), 2):
            t, body = chunks[i], chunks[i + 1] if i + 1 < len(chunks) else ""
            name = re.search(r"(?m)^\s*-?\s*name:\s*['\"]?([^'\"\n]+)", body)
            sec = re.search(r"(?m)^\s*secret:\s*(\S+)", body)
            api = re.search(r"(?m)^\s*apiVersion:\s*(\S+)", body)
            provs.append((t, name.group(1).strip() if name else "", _key_len(sec.group(1)) if sec else 0,
                          api.group(1) if api else ""))
        out.append((resources, provs))
    return out


def _encryption_findings(ctx, root, cfg_path, owner, source):
    host = _host(root, cfg_path)
    txt = _read(root, cfg_path)
    if txt is None:
        ctx.note("Kubernetes: EncryptionConfiguration %s nicht lesbar (Root noetig?)" % host)
        return
    parsed = parse_encryption_config(txt)
    if not any(provs for _, provs in parsed):
        ctx.note("Kubernetes: EncryptionConfiguration %s nicht auswertbar (Format unbekannt)" % host)
    for resources, provs in parsed:   # Datei enthaelt Schluessel: nie nach raw/
        if not provs:
            continue
        t, name, kl, api = provs[0]
        algs, flags = [], []
        bits = kl * 8 if kl in (16, 24, 32) else 0
        if t == "aescbc":
            algs = ["AES-%d-CBC" % bits if bits else "AES-CBC"]
            flags.append("aescbc: von Kubernetes wegen Padding-Oracle-Anfaelligkeit nicht empfohlen - "
                         "secretbox oder KMS v2")
        elif t == "aesgcm":
            algs = ["AES-%d-GCM" % bits if bits else "AES-GCM"]
            flags.append("aesgcm: Schluessel muss alle 200.000 Schreibvorgaenge rotiert werden")
        elif t == "secretbox":
            algs = ["secretbox"]
        elif t == "kms":
            flags.append("KMS-Plugin %s%s: Schluesselverwaltung extern - Verfahren des KMS pruefen" %
                         (name, " (%s)" % api if api else ""))
            if api == "v2":
                algs = ["AES-256-GCM"]
        elif t == "identity":
            flags.append("Schreib-Provider identity: %s unverschluesselt in etcd gespeichert" %
                         (", ".join(resources) or "Ressourcen"))
        _cfg(ctx, "etcd-Verschluesselung %s (%s)" % (", ".join(resources) or "?", owner), path=host,
             protocol="encryption-at-rest", service=owner,
             details="Schreib-Provider %s%s%s; weitere: %s" % (
                 t, " %s" % name if name else "", ", Schluessel %d Bit" % bits if bits else "",
                 ", ".join(p[0] for p in provs[1:]) or "-"),
             algorithms=algs, flags=flags, extra={"source": source})


def _k8s_tls(ctx, name, path, service, version, godebug, suites, minver, extra, live_hint):
    kex = go_default_kex(version, godebug)
    flags = _tls_flags(minver)
    extra = dict(extra, k8s_version=version, tls_min_version=minver)
    if kex:
        extra["kex_source"] = "abgeleitet aus Kubernetes %s (Go-Standard ohne CurvePreferences)" % version
        flags.append("Schluesselaustausch aus Kubernetes-Version abgeleitet (Go-Standard) - per Live-Handshake "
                     "bestaetigen")
        if re.match(r"v?1\.32\.", version or ""):
            flags.append("Kubernetes 1.32: spaete Patch-Releases ggf. mit Go 1.24 gebaut (X25519MLKEM768 statt "
                         "Kyber-Draft) - beides PQ-Hybrid")
    else:
        flags.append("Kubernetes-Version unbekannt: Go-Standard-Schluesselaustausch nicht ableitbar%s" % live_hint)
    if godebug:
        extra["GODEBUG"] = godebug
    a = _proto(ctx, name, protocol="tls", path=path, service=service, kex=kex, suites=suites, extra=extra)
    _add_flags(a, flags)
    return a


def scan_kubernetes(ctx, root="/", live=None):
    live = _live(root, live)
    k8s_version = ""
    manifests = {}
    for mf in _glob(root, "etc/kubernetes/manifests/*.yaml", "etc/kubernetes/manifests/*.yml"):
        txt = _read(root, mf)
        if txt is None:
            continue
        _save(ctx, "kubernetes", root, mf, txt)
        m = parse_manifest(txt)
        manifests[mf] = m
        if m["component"].startswith("kube-") and m["version"]:
            k8s_version = k8s_version or m["version"]
    kubelet_cfg = _j(root, "var/lib/kubelet/config.yaml")
    if not k8s_version and live and (manifests or _exists(root, kubelet_cfg)) and ctx.have("kubelet"):
        m = re.search(r"v(\d+\.\d+(?:\.\d+)?)", ctx.run(["kubelet", "--version"], record=True))
        k8s_version = m.group(1) if m else ""
    hint = "" if live else " (Dateibaum-Scan)"
    for mf, m in sorted(manifests.items()):
        f, host = m["flags"], _host(root, mf)
        comp = m["component"] or os.path.splitext(os.path.basename(mf))[0]
        if comp == "kube-apiserver":
            _k8s_tls(ctx, "kube-apiserver TLS (%s)" % host, host, "Kubernetes", k8s_version, m["godebug"],
                     _split(f.get("tls-cipher-suites", "")), f.get("tls-min-version", ""),
                     {"tls-cert-file": f.get("tls-cert-file", "")}, hint)
            enc = f.get("encryption-provider-config")
            if enc:
                _encryption_findings(ctx, root, _j(root, enc), "kube-apiserver", host)
            else:
                _cfg(ctx, "etcd-Verschluesselung secrets (kube-apiserver)", path=host,
                     protocol="encryption-at-rest", service="Kubernetes",
                     details="kein --encryption-provider-config: Provider identity",
                     algorithms=[], flags=["Secrets unverschluesselt in etcd gespeichert (kein "
                                           "--encryption-provider-config)"])
        elif comp == "etcd":
            a = _proto(ctx, "etcd TLS (%s)" % host, protocol="tls", path=host, service="etcd",
                       suites=_split(f.get("cipher-suites", "")),
                       extra={"etcd_version": m["version"], "tls_min_version": f.get("tls-min-version", ""),
                              "client-cert-auth": f.get("client-cert-auth", ""), "cert-file": f.get("cert-file", "")})
            _add_flags(a, _tls_flags(f.get("tls-min-version", "")) +
                       ["Schluesselaustausch: Go-Standard der etcd-Version %s - per Live-Handshake (Port 2379) "
                        "bestaetigen" % (m["version"] or "?")])
    txt = _read(root, kubelet_cfg)
    if txt is not None:
        _save(ctx, "kubernetes", root, kubelet_cfg, txt)
        _k8s_tls(ctx, "kubelet TLS (/var/lib/kubelet/config.yaml)", "/var/lib/kubelet/config.yaml", "kubelet",
                 k8s_version, "", _yaml_list(txt, "tlsCipherSuites"), _yaml_scalar(txt, "tlsMinVersion"), {}, hint)
    for dist in ("k3s", "rke2"):
        cfgp = _j(root, "etc/rancher/%s/config.yaml" % dist)
        txt = _read(root, cfgp)
        enc = _j(root, "var/lib/rancher/%s/server/cred/encryption-config.json" % dist)
        if txt is None and not _exists(root, enc):
            continue
        txt = txt or ""
        if txt:
            _save(ctx, dist, root, cfgp, txt)
        args = {}
        for item in _yaml_list(txt, "kube-apiserver-arg"):
            k, _, v = item.lstrip("-").partition("=")
            args[k] = v
        ver = ""
        if live and ctx.have(dist):
            m = re.search(r"v(\d+\.\d+(?:\.\d+)?)", ctx.run([dist, "--version"], record=True))
            ver = m.group(1) if m else ""
        _k8s_tls(ctx, "%s kube-apiserver TLS (/etc/rancher/%s/config.yaml)" % (dist, dist),
                 "/etc/rancher/%s/config.yaml" % dist, dist, ver, "", _split(args.get("tls-cipher-suites", "")),
                 args.get("tls-min-version", ""), {}, hint)
        if _exists(root, enc):
            _encryption_findings(ctx, root, enc, dist, "/etc/rancher/%s/config.yaml" % dist)
        elif re.search(r"(?m)^\s*secrets-encryption:\s*true", txt):
            ctx.note("%s: secrets-encryption aktiv, Konfiguration %s nicht lesbar" % (dist, _host(root, enc)))


# -------------------------------------------------------------------------- Kerberos
KDC_CONF = ("etc/krb5kdc/kdc.conf", "var/kerberos/krb5kdc/kdc.conf", "var/lib/kerberos/krb5kdc/kdc.conf",
            "var/lib/krb5kdc/kdc.conf", "etc/kdc.conf")
KEYTABS = ("etc/krb5.keytab", "etc/*.keytab", "etc/*/*.keytab", "var/kerberos/krb5kdc/kadm5.keytab",
           "etc/krb5kdc/kadm5.keytab")


def _enctypes(value):
    return [t.split(":")[0] for t in (value or "").split() if t.split(":")[0]]


def scan_kerberos(ctx, root="/", live=None):
    live = _live(root, live)
    for c in KDC_CONF:
        p = _j(root, c)
        txt = _read(root, p)
        if txt is None:
            continue
        _save(ctx, "kdc", root, p, txt)
        sup = [e for m in re.findall(r"(?m)^\s*supported_enctypes\s*=\s*(.+)$", txt) for e in _enctypes(m)]
        mk = re.findall(r"(?m)^\s*master_key_type\s*=\s*(\S+)", txt)
        flags = []
        if not sup:
            sup = ["aes256-cts-hmac-sha1-96", "aes128-cts-hmac-sha1-96"]
            flags.append("supported_enctypes nicht gesetzt: MIT-Standard (AES) angenommen")
        if re.search(r"(?m)^\s*pkinit_(identity|anchors)\s*=", txt):
            flags.append("PKINIT aktiv: Zertifikate/DH der Erstanmeldung sind quantum-unsicher (RSA/ECC/DH)")
        algs = sorted(set(sup + mk))
        broken = sorted({classify(a)["name"] for a in algs if classify(a) and classify(a)["status"] == "broken"})
        if broken:
            flags.insert(0, "klassisch gebrochene enctypes erlaubt: " + ", ".join(broken))
        _cfg(ctx, "Kerberos KDC (%s)" % _host(root, p), path=_host(root, p), protocol="kerberos",
             service="Kerberos KDC", details="supported_enctypes: %s; master_key_type: %s" % (
                 " ".join(sup), mk[0] if mk else "Standard"), algorithms=algs, flags=flags)
    seen = set()
    for kt in _glob(root, *KEYTABS):
        if _real(root, kt) in seen or not _isfile(root, kt):
            continue
        seen.add(_real(root, kt))
        host = _host(root, kt)
        if not ctx.have("klist"):
            ctx.note("klist nicht installiert - enctypes der Keytab %s nicht erfasst" % host)
            _cfg(ctx, "Kerberos-Keytab %s" % host, path=host, protocol="kerberos", service="Kerberos",
                 details="enctypes nicht ermittelt (%s)" % "klist fehlt", algorithms=[])
            continue
        fs = _fs(root)
        if not (os.access(kt, os.R_OK) if fs.live else fs.readable(host)):
            ctx.note("Kerberos-Keytab %s nicht lesbar - enctypes nicht erfasst (sudo verwenden)" % host)
            continue
        # -e zeigt nur Verfahrensnamen; -K (Schluesselbytes) wird nie verwendet. Image: private Kopie (0008)
        with fs.tool_file(kt if fs.live else host, ctx.tmp) as ktp:
            out = ctx.run(["klist", "-k", "-e", ktp], raw="configs/services/klist_%s.txt" %
                          re.sub(r"[^A-Za-z0-9._-]+", "_", host.strip("/"))) if ktp else ""
        counts = {}
        for enc in re.findall(r"(?m)^\s*\d+\s+(?:\S+\s+\S+\s+)?\S+\s+\(([\w:-]+)\)\s*$", out):
            enc = enc.split(":")[-1]          # MIT >= 1.21: "(DEPRECATED:arcfour-hmac)"
            counts[enc] = counts.get(enc, 0) + 1
        _cfg(ctx, "Kerberos-Keytab %s" % host, path=host, protocol="kerberos", service="Kerberos",
             details="enctypes: %s" % (", ".join("%s: %d" % kv for kv in sorted(counts.items())) or "keine erkannt"),
             algorithms=sorted(counts))


# ---------------------------------------------------------------------------- Einstieg
def scan_services(ctx, root="/", live=None):
    for fn in (scan_postgresql, scan_mysql, scan_kubernetes, scan_kerberos):
        try:
            fn(ctx, root, live)
        except Exception as ex:   # ein Dienst darf die anderen nicht abbrechen
            ctx.note("Teilscan %s fehlgeschlagen: %s" % (fn.__name__, ex))
    try:
        scan_dnssec(ctx, root)
    except Exception as ex:
        ctx.note("Teilscan scan_dnssec fehlgeschlagen: %s" % ex)
