"""Flotte per SSH: pqc-inventory ssh HOST [HOST ...] [-- SCAN-OPTIONEN]

Fuehrt den unveraenderten, read-only Scan ueber den OpenSSH-Client des Bedieners (BatchMode, dessen ssh-Konfiguration,
Agent und known_hosts) auf jedem genannten Host aus und legt jede Scan-Ausgabe als DIR/<host>/ ab, genau das Layout,
das `pqc-inventory merge DIR` liest. Auf dem Zielhost wird nichts installiert: das laufende pqcinv-Paket geht als
Zip-Anwendung ueber stdin der SSH-Verbindung, ein POSIX-sh-Skript fuehrt es in einem privaten mktemp-Verzeichnis aus,
schickt die Ausgabe als tar-Strom zurueck und loescht das Verzeichnis beim Beenden.

Der tar-Strom eines Zielhosts ist nicht vertrauenswuerdig: nur regulaere Dateien und Verzeichnisse mit relativen Namen,
Groessen- und Anzahlgrenzen, Ablage erst nach vollstaendigem Empfang (atomares rename).

Exit-Codes: 0 = alle Hosts gesammelt, keine P1-Fundstelle; 1 = alle gesammelt, P1 auf mindestens einem Host (oder in
der Flotte); 2 = Aufruffehler; 3 = mindestens ein Host fehlgeschlagen. Entscheidungen:
openspec/changes/0016-fleet-ssh-runner/design.md.
"""
import argparse
import datetime
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
import threading
import time
import zipfile

from . import __version__
from .i18n import DEFAULT_LANG, LANGS, Translator

EXIT_OK, EXIT_P1, EXIT_USAGE, EXIT_FAILED, EXIT_ABORT = 0, 1, 2, 3, 130
CBOM = "cbom.cdx.json"
FLEET_DIR = "_fleet"
RUN_FILE = "ssh-run.json"
MAX_MEMBERS = 10000             # Dateien je Host-Ausgabe (design.md, Entscheidung 6)
MAX_NAME = 1024                 # Laenge eines Namens im tar-Strom
STDERR_KEEP = 64 * 1024         # behaltene stderr-Bytes je Host (Ende)
ERROR_MAX = 2048                # Zeichen der Fehlermeldung in ssh-run.json
CHUNK = 1 << 20
SSH_OPTS = ["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=30",
            "-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=4"]
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_LABEL = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]*\Z")
_BAD_DEST = re.compile(r"[\s\x00-\x1f\x7f]")
ZIP_TIME = (1980, 1, 1, 0, 0, 0)
PYZ_MAIN = "import sys\nfrom pqcinv.cli import main\nsys.exit(main())\n"

# Exit-Codes des Skripts auf dem Zielhost fuer seine Vorbereitungsschritte (design.md, Entscheidung 3)
E_REMOTE = {90: "mktemp -d fehlgeschlagen (kein beschreibbares Temp-Verzeichnis)",
            91: "Uebertragung von pqc-inventory zum Zielhost fehlgeschlagen",
            92: "Python >= 3.8 nicht gefunden (%s)",
            93: "Der Scan hat keine cbom.cdx.json erzeugt",
            94: "tar auf dem Zielhost fehlgeschlagen"}
E_SSH = "SSH-Verbindung fehlgeschlagen"
E_SCAN_RC = "Befehl auf dem Zielhost endete mit Exit-Code %d"
E_TIMEOUT = "Zeitlimit von %d s ueberschritten, Verbindung beendet"
E_TOO_BIG = "Ausgabe groesser als %d MB, Uebertragung abgebrochen"
E_ARCHIVE = "Ungueltige Ausgabe vom Zielhost: %s"
E_NO_CBOM = "Ausgabe vom Zielhost enthaelt keine cbom.cdx.json"
E_EXISTS = "%s existiert, enthaelt aber keinen Scan; entfernen oder --rescan angeben"
E_LOCAL = "Lokaler Fehler: %s"
E_ABORTED = "Abgebrochen"


class UsageError(Exception):
    pass


class BadArchive(Exception):
    pass


# ------------------------------------------------------------------------------------------------ Aufruf
def build_parser(t):
    ap = argparse.ArgumentParser(
        prog="pqc-inventory ssh",
        usage="pqc-inventory ssh [OPTIONS] HOST [HOST ...] [-- SCAN-OPTIONS ...]",
        description=t("Fuehrt den read-only Scan per SSH auf mehreren Hosts aus (ssh-Konfiguration, Agent und "
                      "known_hosts des Bedieners, BatchMode, nichts wird installiert) und legt jede Ausgabe als "
                      "DIR/<host>/ ab, das Layout von pqc-inventory merge. Optionen nach -- gehen an jeden Scan. "
                      "Exit-Code 0 = alles gesammelt, 1 = P1-Fundstellen, 2 = Aufruffehler, 3 = Host fehlgeschlagen."))
    ap.add_argument("hosts", nargs="*", metavar="HOST",
                    help=t("SSH-Ziel wie bei ssh (host, user@host, Alias aus ~/.ssh/config); NAME=ZIEL legt den "
                           "Verzeichnisnamen fest"))
    ap.add_argument("--hosts", dest="hosts_file", metavar="FILE",
                    help=t("Datei mit einem SSH-Ziel je Zeile (# Kommentare, Leerzeilen ignoriert)"))
    ap.add_argument("-o", "--out", default=None,
                    help=t("Ausgabeverzeichnis (Standard: ./pqc-inventory-ssh-<datum>)"))
    ap.add_argument("-j", "--jobs", type=int, default=4, help=t("Hosts parallel (Standard: 4)"))
    ap.add_argument("--sudo", action="store_true",
                    help=t("Scan auf dem Zielhost mit sudo -n als root ausfuehren (ohne Passwortabfrage)"))
    ap.add_argument("--python", default="python3", metavar="PY",
                    help=t("Python-Interpreter auf dem Zielhost (Standard: python3, mindestens 3.8)"))
    ap.add_argument("--timeout", type=int, default=3600, metavar="S",
                    help=t("Zeitlimit je Host in Sekunden (Standard: 3600)"))
    ap.add_argument("--max-output-mb", type=int, default=512, metavar="MB",
                    help=t("max. Groesse der Ausgabe je Host (Standard: 512)"))
    ap.add_argument("--ssh", default="ssh", metavar="PROG", help=t("SSH-Client (Standard: ssh)"))
    ap.add_argument("-F", "--ssh-config", default=None, metavar="FILE",
                    help=t("ssh-Konfigurationsdatei (wie ssh -F)"))
    ap.add_argument("--rescan", action="store_true",
                    help=t("Hosts mit vorhandenem Ergebnis in DIR erneut scannen (Standard: ueberspringen)"))
    ap.add_argument("--merge", action="store_true",
                    help=t("danach alle Scans in DIR mit pqc-inventory merge nach DIR/_fleet zusammenfuehren"))
    ap.add_argument("--name", default="fleet", help=t("Name der Flotte fuer --merge (Standard: fleet)"))
    ap.add_argument("--lang", choices=list(LANGS), default=DEFAULT_LANG,
                    help=t("Sprache von Konsole und Reports (Standard: de)"))
    return ap


def _requested_lang(argv):
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--lang", default=DEFAULT_LANG)
    try:
        lang = pre.parse_known_args(argv)[0].lang
    except SystemExit:
        return DEFAULT_LANG
    return lang if lang in LANGS else DEFAULT_LANG


def clean(s, limit=None):
    """Text aus fremder Quelle fuer Konsole und JSON: ohne Steuerzeichen, gekuerzt."""
    s = _CTRL.sub("?", s if isinstance(s, str) else str(s))
    return s if limit is None or len(s) <= limit else s[:limit] + "..."


def label_of(dest):
    """SSH-Ziel -> Verzeichnisname: ohne Schema, Benutzer und Port; Zeichen ausser [A-Za-z0-9._-] werden '_'
    (gleiche Regel wie die Host-Labels von merge)."""
    host = dest
    if host.startswith("ssh://"):
        host = host[6:].split("/", 1)[0]
        host = host.rsplit("@", 1)[-1]
        if host.startswith("["):
            host = host[1:].split("]", 1)[0]
        elif host.count(":") == 1:
            host = host.split(":", 1)[0]
    else:
        host = host.rsplit("@", 1)[-1]
    return re.sub(r"[^A-Za-z0-9._-]", "_", host.strip("[]"))


def parse_target(spec, t):
    """'ziel' oder 'name=ziel' -> (label, ziel). Optionsinjektion in ssh ist ein Aufruffehler (design.md, Entsch. 1)."""
    label, dest = None, spec
    m = re.match(r"\A([A-Za-z0-9][A-Za-z0-9._-]*)=(.*)\Z", spec, re.S)
    if m:
        label, dest = m.group(1), m.group(2)
    if not dest or dest.startswith("-") or _BAD_DEST.search(dest):
        raise UsageError(t("Ungueltiges SSH-Ziel: %s (darf nicht mit - beginnen und keine Leer- oder Steuerzeichen "
                           "enthalten)", clean(spec, 200)))
    label = label or label_of(dest)
    if not _LABEL.match(label) or label == FLEET_DIR:
        raise UsageError(t("Aus dem SSH-Ziel %s ergibt sich kein gueltiger Verzeichnisname (%s); NAME=ZIEL angeben",
                           clean(dest, 200), clean(label, 200)))
    return label, dest


def read_hosts_file(path, t):
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except (OSError, UnicodeDecodeError) as ex:
        raise UsageError(t("Host-Datei nicht lesbar: %s (%s)", clean(path), clean(getattr(ex, "strerror", None) or ex)))
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]


def targets(args, t):
    specs = list(args.hosts) + (read_hosts_file(args.hosts_file, t) if args.hosts_file else [])
    if not specs:
        raise UsageError(t("Kein Host angegeben (HOST oder --hosts FILE)"))
    out, seen = [], {}
    for s in specs:
        label, dest = parse_target(s, t)
        if label in seen:
            if seen[label] == dest:
                continue                                    # dasselbe Ziel doppelt: einmal scannen
            raise UsageError(t("Zwei SSH-Ziele ergeben denselben Verzeichnisnamen %s (%s, %s); NAME=ZIEL angeben",
                               label, clean(seen[label], 200), clean(dest, 200)))
        seen[label] = dest
        out.append((label, dest))
    return sorted(out)


def scan_options(scan_args, lang, t):
    """Optionen nach -- mit dem Parser des Scans selbst pruefen (faengt auch Abkuerzungen wie --ou ab)."""
    from .cli import build_parser as scan_parser
    if scan_args[:1] and scan_args[0] in ("diff", "merge", "ssh"):
        raise UsageError(t("Nach -- sind nur Scan-Optionen erlaubt, kein Unterbefehl (%s)", clean(scan_args[0])))
    opts = ["--lang", lang] + list(scan_args)              # ein --lang nach -- gewinnt (argparse: letzter Wert)
    err = io.StringIO()
    old = sys.stderr
    try:
        sys.stderr = err
        ns = scan_parser(Translator(lang)).parse_args(opts)
    except SystemExit:
        raise UsageError(t("Ungueltige Scan-Optionen nach --: %s", clean(err.getvalue().strip().splitlines()[-1]
                                                                           if err.getvalue().strip() else
                                                                           " ".join(scan_args), 300)))
    finally:
        sys.stderr = old
    if ns.out is not None:
        raise UsageError(t("-o/--out ist nach -- nicht erlaubt: das Ausgabeverzeichnis bestimmt pqc-inventory ssh (-o)"))
    return opts


# ------------------------------------------------------------------------------------------------ Zielhost
def build_pyz():
    """Zip-Anwendung des laufenden pqcinv-Pakets, im Speicher, reproduzierbar (sortiert, feste Zeitstempel)."""
    pkg = os.path.dirname(os.path.abspath(__file__))
    files = []
    for dp, dns, fns in os.walk(pkg):
        dns[:] = sorted(d for d in dns if d != "__pycache__")
        for f in sorted(fns):
            if f.endswith(".py"):
                full = os.path.join(dp, f)
                files.append(("pqcinv/" + os.path.relpath(full, pkg).replace(os.sep, "/"), full))
    if not any(a == "pqcinv/cli.py" for a, _ in files):
        raise UsageError("pqcinv package files not found in %s" % pkg)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for arc, data in [("__main__.py", PYZ_MAIN.encode())] + [(a, open(f, "rb").read()) for a, f in sorted(files)]:
            zi = zipfile.ZipInfo(arc, ZIP_TIME)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            z.writestr(zi, data)
    return buf.getvalue()


def remote_script(python, opts):
    """POSIX-sh-Skript fuer den Zielhost (GNU und BusyBox). Schreibt nur in ein privates mktemp-Verzeichnis, das der
    EXIT-Trap entfernt; Exit-Status = Exit-Code des Scans oder 90-94 fuer einen Vorbereitungsschritt."""
    q = shlex.quote
    py = q(python)
    return "\n".join([
        "umask 077",
        'd=$(mktemp -d "${TMPDIR:-/tmp}/pqcinv.XXXXXX") || exit 90',
        "trap 'rm -rf \"$d\"' EXIT",
        "trap 'exit 129' HUP",
        "trap 'exit 130' INT",
        "trap 'exit 143' TERM",
        'cat > "$d/pqcinv.pyz" || exit 91',
        "command -v %s >/dev/null 2>&1 || exit 92" % py,
        "%s -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' </dev/null >/dev/null 2>&1 || exit 92" % py,
        "rc=0",
        '%s -I "$d/pqcinv.pyz" -o "$d/out" %s </dev/null >"$d/scan.log" 2>&1 || rc=$?' % (py, " ".join(q(a) for a in opts)),
        'if [ ! -f "$d/out/cbom.cdx.json" ]; then tail -n 20 "$d/scan.log" >&2; exit 93; fi',
        'if [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ]; then tail -n 20 "$d/scan.log" >&2; fi',
        'tar -C "$d/out" -cf - . || exit 94',
        'exit "$rc"',
    ])


def ssh_command(args, dest, script):
    remote = ("sudo -n sh -c " if args.sudo else "sh -c ") + shlex.quote(script)
    return [args.ssh] + SSH_OPTS + (["-F", args.ssh_config] if args.ssh_config else []) + ["--", dest, remote]


# ------------------------------------------------------------------------------------------------ Empfang
def _safe_rel(name):
    """Name im tar-Strom -> relative Pfadteile innerhalb des Host-Verzeichnisses, oder BadArchive."""
    if not isinstance(name, str) or len(name) > MAX_NAME or _CTRL.search(name) or name.startswith("/"):
        raise BadArchive("name %r" % clean(str(name), 200))
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise BadArchive("name %r" % clean(name, 200))
    return parts


def extract(tarpath, dest, max_bytes):
    """tar-Datei eines Zielhosts sicher nach dest (neu) entpacken: nur regulaere Dateien und Verzeichnisse, Namen relativ
    ohne '..', hoechstens MAX_MEMBERS Eintraege und max_bytes Inhalt; jede Datei mit O_EXCL|O_NOFOLLOW selbst geschrieben
    (nie extract/extractall)."""
    os.mkdir(dest, 0o777)            # Rechte wie eine lokale Scan-Ausgabe (umask)
    total = n = 0
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        with tarfile.open(tarpath, "r:") as tf:
            for m in tf:
                n += 1
                if n > MAX_MEMBERS:
                    raise BadArchive("more than %d entries" % MAX_MEMBERS)
                parts = _safe_rel(m.name)
                if m.isdir():
                    if parts:
                        os.makedirs(os.path.join(dest, *parts), 0o777, exist_ok=True)
                    continue
                if not m.isreg():
                    raise BadArchive("not a regular file: %s" % clean(m.name, 200))
                if not parts:
                    raise BadArchive("name %r" % clean(m.name, 200))
                total += max(m.size, 0)
                if total > max_bytes:
                    raise BadArchive("content larger than the limit")
                parent = os.path.join(dest, *parts[:-1])
                os.makedirs(parent, 0o777, exist_ok=True)
                src = tf.extractfile(m)
                fd = os.open(os.path.join(parent, parts[-1]), flags, 0o666)
                with os.fdopen(fd, "wb") as fh:
                    left = m.size
                    while left > 0:
                        b = src.read(min(CHUNK, left))
                        if not b:
                            raise BadArchive("truncated: %s" % clean(m.name, 200))
                        fh.write(b)
                        left -= len(b)
    except (tarfile.TarError, EOFError, ValueError, UnicodeError) as ex:
        raise BadArchive(clean(str(ex), 300) or type(ex).__name__)
    except OSError as ex:
        raise BadArchive(clean(ex.strerror or str(ex), 300))
    cb = os.path.join(dest, CBOM)
    if not os.path.isfile(cb) or os.path.islink(cb):
        raise BadArchive(None)


def _remove(path):
    if os.path.islink(path) or os.path.isfile(path):
        os.unlink(path)
    elif os.path.isdir(path):
        shutil.rmtree(path)


def _paths(out, label):
    return {"final": os.path.join(out, label), "partial": os.path.join(out, ".%s.partial" % label),
            "tar": os.path.join(out, ".%s.tar.partial" % label), "old": os.path.join(out, ".%s.old" % label)}


# ------------------------------------------------------------------------------------------------ Ausfuehrung
class Runner:
    def __init__(self, args, out, pyz, script, t):
        self.args, self.out, self.pyz, self.script, self.t = args, out, pyz, script, t
        self.max_bytes = args.max_output_mb * 1024 * 1024
        self.lock = threading.Lock()
        self.procs = set()
        self.abort = threading.Event()

    def kill_all(self):
        self.abort.set()
        with self.lock:
            procs = list(self.procs)
        for p in procs:
            _kill(p)

    def host(self, label, dest):
        t, p = self.t, _paths(self.out, label)
        cmd = ssh_command(self.args, dest, self.script)
        rec = {"label": label, "destination": dest, "status": "failed", "exit_code": None, "seconds": 0, "error": "",
               "ssh_command": cmd[:-1] + [("sudo -n sh -c " if self.args.sudo else "sh -c ") + "<remote_script>"]}
        t0 = time.time()
        try:
            if os.path.isfile(os.path.join(p["final"], CBOM)) and not self.args.rescan:
                rec["status"] = "skipped"
                return rec
            if os.path.lexists(p["final"]) and not (os.path.isdir(p["final"]) and not os.path.islink(p["final"])
                                                    and (self.args.rescan or not os.listdir(p["final"]))):
                rec["error"] = t(E_EXISTS, p["final"])
                return rec
            if self.abort.is_set():
                rec["error"] = t(E_ABORTED)
                return rec
            rc, err, why = self.transfer(cmd, p["tar"])
            rec["exit_code"] = rc
            if why:
                rec["error"] = why
            elif rc == 255:
                rec["error"] = "%s: %s" % (t(E_SSH), err) if err else t(E_SSH)
            elif rc in E_REMOTE:
                msg = t(E_REMOTE[rc], self.args.python) if rc == 92 else t(E_REMOTE[rc])
                rec["error"] = "%s: %s" % (msg, err) if err else msg
            elif rc not in (0, 2):
                rec["error"] = "%s: %s" % (t(E_SCAN_RC, rc), err) if err else t(E_SCAN_RC, rc)
            else:
                try:
                    extract(p["tar"], p["partial"], self.max_bytes)
                except BadArchive as ex:
                    rec["error"] = t(E_ARCHIVE, ex.args[0]) if ex.args[0] else t(E_NO_CBOM)
                    return rec
                if self.abort.is_set():
                    rec["error"] = t(E_ABORTED)
                    return rec
                if os.path.lexists(p["final"]):           # --rescan: altes Ergebnis erst jetzt beiseite
                    os.rename(p["final"], p["old"])
                try:
                    os.rename(p["partial"], p["final"])
                except OSError:
                    if os.path.lexists(p["old"]):
                        os.rename(p["old"], p["final"])
                    raise
                rec["status"] = "p1" if rc == 2 else "ok"
            return rec
        except OSError as ex:
            rec["error"] = t(E_LOCAL, clean(ex.strerror or str(ex)))
            return rec
        finally:
            rec["seconds"] = round(time.time() - t0)
            rec["error"] = clean(rec["error"], ERROR_MAX)
            for k in ("partial", "tar", "old"):
                try:
                    _remove(p[k])
                except OSError:
                    pass

    def transfer(self, cmd, tarpath):
        """ssh starten, Zip-Anwendung auf stdin, stdout (tar) in tarpath mit Groessengrenze, stderr (Ende) sammeln.
        -> (Exit-Code, stderr-Ende, eigener Abbruchgrund oder '')."""
        t = self.t
        try:
            proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    start_new_session=True)
        except OSError as ex:
            return None, "", t(E_LOCAL, clean(ex.strerror or str(ex)))
        with self.lock:
            self.procs.add(proc)
        why = []
        errbuf = bytearray()

        def feed():
            try:
                proc.stdin.write(self.pyz)
            except (BrokenPipeError, OSError, ValueError):
                pass
            finally:
                try:
                    proc.stdin.close()
                except (BrokenPipeError, OSError, ValueError):
                    pass

        def drain():
            for chunk in iter(lambda: proc.stderr.read(8192), b""):
                errbuf.extend(chunk)
                if len(errbuf) > STDERR_KEEP:
                    del errbuf[:len(errbuf) - STDERR_KEEP]

        def expire():
            why.append(t(E_TIMEOUT, self.args.timeout))
            _kill(proc)

        threads = [threading.Thread(target=feed, daemon=True), threading.Thread(target=drain, daemon=True)]
        for th in threads:
            th.start()
        timer = threading.Timer(self.args.timeout, expire)
        timer.daemon = True
        timer.start()
        try:
            size = 0
            fd = os.open(tarpath, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "wb") as fh:
                for chunk in iter(lambda: proc.stdout.read(CHUNK), b""):
                    size += len(chunk)
                    if size > self.max_bytes:
                        why.append(t(E_TOO_BIG, self.args.max_output_mb))
                        _kill(proc)
                        break
                    fh.write(chunk)
            proc.wait()
        finally:
            timer.cancel()
            if proc.poll() is None:
                _kill(proc)
                proc.wait()
            for th in threads:
                th.join(5)
            for s in (proc.stdout, proc.stderr):
                try:
                    s.close()
                except OSError:
                    pass
            with self.lock:
                self.procs.discard(proc)
        if self.abort.is_set() and not why:
            why.append(t(E_ABORTED))
        lines = errbuf.decode("utf-8", "replace").strip().splitlines()
        err = " | ".join(clean(ln.strip()) for ln in lines[-10:] if ln.strip())
        return proc.returncode, err, why[0] if why else ""


def _kill(proc):
    """ssh und alles, was es gestartet hat (ProxyCommand), beenden: eigene Prozessgruppe (start_new_session)."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass


def _write_json(path, doc):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False, sort_keys=False)
        fh.write("\n")
    os.replace(tmp, path)


def _err(msg):
    sys.stderr.write("pqc-inventory ssh: %s\n" % _CTRL.sub("?", msg))


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    own, scan_args = (argv[:argv.index("--")], argv[argv.index("--") + 1:]) if "--" in argv else (argv, [])
    args = build_parser(Translator(_requested_lang(own))).parse_args(own)        # Aufruffehler: argparse, Exit 2
    t = Translator(args.lang)
    try:
        if args.jobs < 1 or args.timeout < 1 or args.max_output_mb < 1:
            raise UsageError(t("-j, --timeout und --max-output-mb muessen mindestens 1 sein"))
        hosts = targets(args, t)
        opts = scan_options(scan_args, args.lang, t)
        if not shutil.which(args.ssh):
            raise UsageError(t("SSH-Client %s nicht gefunden (OpenSSH-Client installieren oder --ssh angeben)",
                               clean(args.ssh)))
        if args.ssh_config and not os.path.isfile(args.ssh_config):
            raise UsageError(t("Datei oder Verzeichnis nicht gefunden: %s", clean(args.ssh_config)))
        pyz = build_pyz()
    except UsageError as ex:
        _err(ex.args[0])
        return EXIT_USAGE
    out = args.out or "pqc-inventory-ssh-%s" % datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    try:
        os.makedirs(out, exist_ok=True)
        for label, _ in hosts:                       # Reste eines abgebrochenen Laufs (design.md, Entscheidung 6)
            for k, v in _paths(out, label).items():
                if k != "final" and os.path.lexists(v):
                    _remove(v)
    except OSError as ex:
        _err("%s: %s" % (out, ex.strerror or ex))
        return EXIT_USAGE

    runner = Runner(args, out, pyz, remote_script(args.python, opts), t)
    print(t("%d Host(s), %d parallel, Ausgabe nach %s", len(hosts), min(args.jobs, len(hosts)), out))
    results = {}
    pending = list(hosts)
    active = {}
    aborted = False

    def work(label, dest):
        results[label] = runner.host(label, dest)

    def on_term(signum, frame):
        raise KeyboardInterrupt

    try:
        signal.signal(signal.SIGTERM, on_term)              # wie Ctrl-C: ssh-Prozesse beenden, Teilergebnisse entfernen
    except ValueError:                                      # nicht im Hauptthread (eingebettet): nur Ctrl-C
        pass
    try:
        while pending or active:
            while pending and len(active) < args.jobs and not runner.abort.is_set():
                label, dest = pending.pop(0)
                th = threading.Thread(target=work, args=(label, dest), daemon=True)
                active[label] = th
                th.start()
            for label in [lb for lb, th in active.items() if not th.is_alive()]:
                del active[label]
                _print_host(results[label], t)
            if runner.abort.is_set() and not active:
                break
            time.sleep(0.05)
    except KeyboardInterrupt:
        aborted = True
        runner.kill_all()
        for th in active.values():
            th.join(30)
    for label, dest in hosts:
        if label not in results:
            results[label] = {"label": label, "destination": dest, "status": "failed", "exit_code": None,
                              "seconds": 0, "error": t(E_ABORTED), "ssh_command": []}
    recs = [results[lb] for lb, _ in hosts]
    doc = {"tool": "pqc-inventory", "version": __version__,
           "pyz_sha256": hashlib.sha256(pyz).hexdigest(),
           "remote_script": runner.script, "sudo": bool(args.sudo), "scan_options": opts, "hosts": recs}
    try:
        _write_json(os.path.join(out, RUN_FILE), doc)
    except OSError as ex:
        _err("%s: %s" % (out, ex.strerror or ex))
    if aborted:
        _err(t(E_ABORTED))
        return EXIT_ABORT

    n = {s: sum(1 for r in recs if r["status"] == s) for s in ("ok", "p1", "skipped", "failed")}
    print(t("Gesammelt: %d, davon mit P1: %d, uebersprungen: %d, fehlgeschlagen: %d", n["ok"] + n["p1"], n["p1"],
            n["skipped"], n["failed"]))
    print("  " + os.path.join(out, RUN_FILE))
    merge_rc = None
    if args.merge:
        have = [lb for lb, _ in hosts if os.path.isfile(os.path.join(out, lb, CBOM))]
        if have:
            from .merge import main as merge_main
            print(t("Zusammenfuehren nach %s", os.path.join(out, FLEET_DIR)))
            merge_rc = merge_main([out, "-o", os.path.join(out, FLEET_DIR), "--name", args.name, "--lang", args.lang])
        else:
            print(t("Kein Host gesammelt, nichts zusammenzufuehren"))
    if n["failed"]:
        return EXIT_FAILED
    if merge_rc == 2:
        return EXIT_USAGE
    return EXIT_P1 if n["p1"] or merge_rc == 1 else EXIT_OK


def _print_host(rec, t):
    tag = {"ok": "ok", "p1": "P1", "skipped": t("uebersprungen"), "failed": t("FEHLER")}[rec["status"]]
    line = "  [%s] %s (%s, %d s)" % (tag, rec["label"], clean(rec["destination"], 200), rec["seconds"])
    if rec["error"]:
        line += ": " + rec["error"]
    print(line, flush=True)
