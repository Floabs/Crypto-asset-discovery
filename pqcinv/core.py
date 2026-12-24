"""Gemeinsame Infrastruktur: Befehlsausfuehrung, Protokoll, Inventar-Datenmodell.

Der Scan ist read-only: es werden nur Dateien gelesen und Befehle ausgefuehrt,
die den Systemzustand nicht veraendern. Geschrieben wird ausschliesslich in das
Ausgabeverzeichnis und in ein privates Temp-Verzeichnis (wird am Ende geloescht).
"""
import datetime
import hashlib
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import threading

from . import classify
from .i18n import DEFAULT_LANG, Translator
from .rootfs import RootFS, mark_output


CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")

HEARTBEAT = 60        # seconds between two "still running" lines of a slow external tool


class Context:
    def __init__(self, out_dir, roots, max_file_mb=2, probe_network=True, verbose=False, lang=DEFAULT_LANG,
                 root="/", fs_meta=None, image=None):
        self.tr = Translator(lang)   # Sprache der menschenlesbaren Ausgabe (report.md, CSV-Werte, Konsole)
        self.out = os.path.abspath(out_dir)
        self.raw = os.path.join(self.out, "raw")
        os.makedirs(self.raw, exist_ok=True)
        mark_output(self.out)       # later scans skip this directory (0017)
        self.roots = roots
        self.max_file = max_file_mb * 1024 * 1024
        self.probe_network = probe_network
        self.verbose = verbose
        self.cmdlog = open(os.path.join(self.out, "commands.log"), "w", encoding="utf-8", errors="replace")
        self.tmp = tempfile.mkdtemp(prefix="pqcinv-")
        os.chmod(self.tmp, 0o700)
        # every file access of every scanner goes through fs; image mode (root != /) confines it to the
        # scanned tree and never describes the host (openspec change 0008-container-image-scan)
        self.fs = RootFS(root, exclude=(self.out, self.tmp), meta=fs_meta)
        if self.fs.live:
            # the tool's own code (e.g. /opt/pqc-inventory/pqcinv) holds rule patterns and sample strings, not host
            # material: gitleaks reported it as plaintext secrets (0017)
            self.fs.exclude(os.path.dirname(os.path.abspath(__file__)))
        self.image = image      # image archive / OCI layout description (0013): ref, digest, platform, source
        self.live = self.fs.live
        self.started = datetime.datetime.now(datetime.timezone.utc)
        self.is_root = os.geteuid() == 0
        self.inv = Inventory()
        self.notes = []          # Hinweise fuer den Report (uebersprungene Schritte etc.)
        self._pkgdb = None
        self.path_refs = {}      # Datei -> [(Konfiguration, Dienst)], gefuellt von configs.build_path_refs

    # ------------------------------------------------------------------ helpers
    @property
    def lang(self):
        return self.tr.lang

    def _emit(self, msg):
        msg = CONTROL.sub("?", msg)     # file names reach root's terminal: no escape sequences, no forged log lines
        print("[pqc-inventory] " + msg, flush=True)
        self.cmdlog.write("# " + msg + "\n")

    def log(self, msg):
        self._emit(self.tr.text(msg))

    def note(self, msg):
        self.notes.append(CONTROL.sub("?", msg))      # Quelltext (deutsch) - der Report uebersetzt beim Schreiben
        self._emit(self.tr("HINWEIS: %s", self.tr.text(msg)))

    @staticmethod
    def have(tool):
        return shutil.which(tool) is not None

    def run(self, cmd, raw=None, timeout=120, inp=None, record=True, binary=False, env=None, result=None,
            progress=None, step=None):
        """Befehl ausfuehren, protokollieren, stdout (+stderr bei raw) liefern. Nie interaktiv.

        ``result``: optional dict, filled with ``rc`` (None: not run to the end), ``stderr`` and ``error``, for
        callers that have to explain a missing result (0018). ``progress``: name of a slow tool; the terminal then
        shows every minute that it is still running (0019). ``step(stderr so far)`` names what it is doing."""
        shell = isinstance(cmd, str)
        txt = cmd if shell else " ".join(shlex.quote(c) for c in cmd)
        if record:
            self.cmdlog.write("$ " + txt + "\n")
            self.cmdlog.flush()
        if isinstance(inp, bytes) and not binary:      # text mode needs str input (PEM blobs arrive as bytes)
            inp = inp.decode("latin-1")
        e = dict(os.environ, LC_ALL="C", LANG="C")
        if env:
            e.update(env)
        res = result if result is not None else {}
        res.update(rc=None, stderr="", error="")
        done = threading.Event()
        errfile = tempfile.TemporaryFile(dir=self.tmp) if step else None
        if progress:
            threading.Thread(target=self._heartbeat, args=(progress, timeout, done, errfile, step), daemon=True).start()
        try:
            p = subprocess.run(cmd, shell=shell, input=inp, stdout=subprocess.PIPE, timeout=timeout,
                               stderr=errfile or subprocess.PIPE,
                               env=e, text=not binary,
                               stdin=None if inp is not None else subprocess.DEVNULL,
                               **({} if binary else {"errors": "replace"}))
            out = p.stdout if binary else p.stdout + ("\n" + p.stderr if (raw and p.stderr) else "")
            res.update(rc=p.returncode, stderr=p.stderr if not binary else p.stderr.decode(errors="replace"))
            if record and p.returncode:
                self.cmdlog.write("#   -> Exit-Code %d\n" % p.returncode)
                self.cmdlog.flush()
        except Exception as ex:  # fehlendes Werkzeug, Timeout ...
            out = b"" if binary else ""
            err = getattr(ex, "stderr", None) or ""        # TimeoutExpired: what the tool said until then
            res.update(stderr=err.decode(errors="replace") if isinstance(err, bytes) else err,
                       error="timeout" if isinstance(ex, subprocess.TimeoutExpired) else str(ex))
            if record:
                self.cmdlog.write("#   -> Fehler: %s\n" % ex)
        finally:
            done.set()
        if errfile:
            res["stderr"] = _read_all(errfile).decode(errors="replace")
            errfile.close()
        if raw and not binary:
            self.save_raw(raw, "$ " + txt + "\n\n" + out)
        return out

    def _heartbeat(self, tool, limit, done, errfile=None, step=None):
        """Terminal only: commands.log stays free of timing."""
        n = 0
        while not done.wait(HEARTBEAT):
            n += HEARTBEAT
            msg = self.tr("   %s laeuft noch (%d min, Abbruch nach %d min)", tool, n // 60, limit // 60) if limit else \
                self.tr("   %s laeuft noch (%d min)", tool, n // 60)
            if errfile and not done.is_set():
                try:
                    now = step(_read_all(errfile).decode(errors="replace"))
                except (OSError, ValueError):       # closed: the tool has just ended
                    now = ""
                msg += ": " + (self.tr("zuletzt fertig: %s", now) if now else self.tr("liest das Dateisystem ein"))
            print("[pqc-inventory] " + CONTROL.sub("?", msg), flush=True)

    def save_raw(self, name, text):
        path = os.path.join(self.raw, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", errors="replace") as f:
            f.write(text)

    def tmpfile(self, data, mode=0o600):
        fd, path = tempfile.mkstemp(dir=self.tmp)
        os.write(fd, data if isinstance(data, bytes) else data.encode())
        os.close(fd)
        os.chmod(path, mode)
        return path

    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)
        self.cmdlog.close()

    # ------------------------------------------------------------ package owner
    @property
    def pkgdb(self):
        if self._pkgdb is None:
            from .pkgdb import PackageDB
            self._pkgdb = PackageDB(root=self.fs.root, runner=lambda cmd: self.run(cmd, timeout=600),
                                    tmpdir=self.tmp)
        return self._pkgdb

    def pkg_of(self, path):
        """Installed package that owns the file (dpkg, rpm, pacman or apk), "" if none."""
        return self.pkgdb.owner(path)


def _read_all(f):
    """Whole content of a file another process writes to; pread leaves the shared file position alone."""
    return os.pread(f.fileno(), os.fstat(f.fileno()).st_size, 0)


def failure_reason(res):
    """Why an external tool gave no result, from the ``result`` of Context.run (German source text, one line)."""
    err = re.sub(r"\x1b\[[0-9;]*[A-Za-z]|[\x00-\x08\x0b-\x1f\x7f]", "", res.get("stderr") or "")    # colours, controls
    lines = [ln.strip() for ln in err.splitlines() if ln.strip()]
    said = [ln for ln in lines if re.search(r"(?i)\b(error|fatal|panic|failed)\b", ln)] or lines   # not "see --help"
    last = said[-1][:300] if said else ""
    rc = res.get("rc")
    if res.get("error") == "timeout":
        return "Zeitlimit ueberschritten: %s" % last if last else "Zeitlimit ueberschritten"
    if res.get("error"):
        return "nicht ausfuehrbar: %s" % res["error"][:300]
    if rc in (-9, 137):
        return "vom System beendet (SIGKILL), vermutlich zu wenig Arbeitsspeicher: %s" % last if last else \
            "vom System beendet (SIGKILL), vermutlich zu wenig Arbeitsspeicher"
    if rc is not None and rc < 0:
        return "durch Signal %d beendet: %s" % (-rc, last) if last else "durch Signal %d beendet" % -rc
    return "Exit-Code %s: %s" % (rc, last) if last else "Exit-Code %s" % rc


def _glob(pattern):
    import glob
    return glob.glob(pattern)


def file_meta(path, fs=None):
    """Owner, group, mode and mtime of a file (no content). ``fs``: RootFS of the scan (owner names from the
    scanned tree in image mode); None means the host."""
    fs = fs or _HOST_FS
    try:
        st = fs.lstat(path)
    except (OSError, ValueError):
        return {}
    owner, group = fs.owner_names(st.st_uid, st.st_gid)
    return {"owner": owner, "group": group, "mode": stat.filemode(st.st_mode),
            "world_readable": bool(st.st_mode & stat.S_IROTH),
            "group_readable": bool(st.st_mode & stat.S_IRGRP),
            "mtime": datetime.datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds")}


_HOST_FS = RootFS("/")


class Inventory:
    """Alle Funde. assets = konkrete Fundstellen, algorithms = aggregierte Verfahren."""

    def __init__(self):
        self.assets = []
        self.algorithms = {}     # normierter Name -> dict
        self.libraries = {}      # key -> dict
        self.system = {}
        self.certs = {}          # SHA-256 fingerprint -> certificate asset (files and live handshakes)
        self._keys = set()
        self._algo_src = {}      # normierter Name -> Rohname, dessen Einstufung gilt

    def algo(self, raw_name, where=None, source=None):
        """Verfahren registrieren und dessen bom-ref liefern."""
        c = classify.classify(raw_name)
        if c is None:
            return None
        a = self.algorithms.setdefault(c["name"], dict(c, occurrences=set(), sources=set(),
                                                         raw_names=set()))
        # Mehrere Rohnamen koennen auf denselben Namen mit unterschiedlicher Einstufung fallen ("rsa" = pke,
        # "RSA-SHA256" = signature). Massgeblich ist der kleinste Rohname, nicht der zuerst gesehene: die
        # Reihenfolge haengt von Mengen-Iteration und damit von PYTHONHASHSEED ab (Invariante 3).
        src = self._algo_src.get(c["name"])
        if src is None or raw_name < src:
            self._algo_src[c["name"]] = raw_name
            a.update(c)
        a["raw_names"].add(raw_name)
        if where:
            a["occurrences"].add(where)
        if source:
            a["sources"].add(source)
        return "algo:" + c["name"]

    def add(self, kind, name, *, key=None, **fields):
        """Fundstelle hinzufuegen. key dedupliziert (z. B. Zertifikat-Fingerprint)."""
        key = key or (kind, name, fields.get("path"))
        if key in self._keys:
            for a in self.assets:
                if a["_key"] == key and fields.get("path"):
                    a.setdefault("also_at", [])
                    if fields["path"] != a.get("path") and fields["path"] not in a["also_at"]:
                        a["also_at"].append(fields["path"])
            return None
        self._keys.add(key)
        ref = "%s:%s" % (kind, hashlib.sha1(repr(key).encode()).hexdigest()[:12])
        asset = {"_key": key, "ref": ref, "kind": kind, "name": name, "algorithms": []}
        asset.update(fields)
        for alg in fields.get("algorithms", []):
            self.algo(alg, where=fields.get("path") or name, source=kind)
        self.assets.append(asset)
        return asset

    def lib(self, key, **fields):
        d = self.libraries.setdefault(key, {"name": key, "paths": set(), "algorithms": set(),
                                           "users": set()})
        for k, v in fields.items():
            if isinstance(d.get(k), set):
                d[k].update(v if isinstance(v, (set, list, tuple)) else [v])
            elif v:
                d[k] = v
        return d
