"""Gemeinsame Infrastruktur: Befehlsausfuehrung, Protokoll, Inventar-Datenmodell.

Der Scan ist read-only: es werden nur Dateien gelesen und Befehle ausgefuehrt,
die den Systemzustand nicht veraendern. Geschrieben wird ausschliesslich in das
Ausgabeverzeichnis und in ein privates Temp-Verzeichnis (wird am Ende geloescht).
"""
import datetime
import grp
import hashlib
import os
import pwd
import shlex
import shutil
import stat
import subprocess
import tempfile

from . import classify


class Context:
    def __init__(self, out_dir, roots, max_file_mb=2, probe_network=True, verbose=False):
        self.out = os.path.abspath(out_dir)
        self.raw = os.path.join(self.out, "raw")
        os.makedirs(self.raw, exist_ok=True)
        self.roots = roots
        self.max_file = max_file_mb * 1024 * 1024
        self.probe_network = probe_network
        self.verbose = verbose
        self.cmdlog = open(os.path.join(self.out, "commands.log"), "w", encoding="utf-8")
        self.tmp = tempfile.mkdtemp(prefix="pqcinv-")
        os.chmod(self.tmp, 0o700)
        self.started = datetime.datetime.now(datetime.timezone.utc)
        self.is_root = os.geteuid() == 0
        self.inv = Inventory()
        self.notes = []          # Hinweise fuer den Report (uebersprungene Schritte etc.)
        self._dpkg_cache = {}
        self._dpkg_index = None

    # ------------------------------------------------------------------ helpers
    def log(self, msg):
        print("[pqc-inventory] " + msg, flush=True)
        self.cmdlog.write("# " + msg + "\n")

    def note(self, msg):
        self.notes.append(msg)
        self.log("HINWEIS: " + msg)

    @staticmethod
    def have(tool):
        return shutil.which(tool) is not None

    def run(self, cmd, raw=None, timeout=120, inp=None, record=True, binary=False, env=None):
        """Befehl ausfuehren, protokollieren, stdout (+stderr bei raw) liefern. Nie interaktiv."""
        shell = isinstance(cmd, str)
        txt = cmd if shell else " ".join(shlex.quote(c) for c in cmd)
        if record:
            self.cmdlog.write("$ " + txt + "\n")
            self.cmdlog.flush()
        e = dict(os.environ, LC_ALL="C", LANG="C")
        if env:
            e.update(env)
        try:
            p = subprocess.run(cmd, shell=shell, input=inp, capture_output=True, timeout=timeout,
                               env=e, text=not binary,
                               stdin=None if inp is not None else subprocess.DEVNULL,
                               **({} if binary else {"errors": "replace"}))
            out = p.stdout if binary else p.stdout + ("\n" + p.stderr if (raw and p.stderr) else "")
        except Exception as ex:  # fehlendes Werkzeug, Timeout ...
            out = b"" if binary else ""
            if record:
                self.cmdlog.write("#   -> Fehler: %s\n" % ex)
        if raw and not binary:
            self.save_raw(raw, "$ " + txt + "\n\n" + out)
        return out

    def save_raw(self, name, text):
        path = os.path.join(self.raw, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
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
    def pkg_of(self, path):
        """Debian-Paket, das die Datei installiert hat (ueber /var/lib/dpkg/info/*.list, schnell)."""
        if self._dpkg_index is None:
            self._dpkg_index = {}
            for lst in _glob("/var/lib/dpkg/info/*.list"):
                pkg = os.path.basename(lst)[:-5].split(":")[0]
                try:
                    with open(lst, encoding="utf-8", errors="replace") as f:
                        for line in f:
                            self._dpkg_index[line.rstrip("\n")] = pkg
                except OSError:
                    pass
        p = self._dpkg_index.get(path)
        if p is None:
            real = os.path.realpath(path)
            p = self._dpkg_index.get(real)
            if p is None and real.startswith("/usr/"):        # usrmerge: /lib -> /usr/lib
                p = self._dpkg_index.get(real[4:])
        return p or ""


def _glob(pattern):
    import glob
    return glob.glob(pattern)


def file_meta(path):
    try:
        st = os.lstat(path)
    except OSError:
        return {}
    try:
        owner = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        owner = str(st.st_uid)
    try:
        group = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        group = str(st.st_gid)
    return {"owner": owner, "group": group, "mode": stat.filemode(st.st_mode),
            "world_readable": bool(st.st_mode & stat.S_IROTH),
            "group_readable": bool(st.st_mode & stat.S_IRGRP),
            "mtime": datetime.datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds")}


class Inventory:
    """Alle Funde. assets = konkrete Fundstellen, algorithms = aggregierte Verfahren."""

    def __init__(self):
        self.assets = []
        self.algorithms = {}     # normierter Name -> dict
        self.libraries = {}      # key -> dict
        self.system = {}
        self._keys = set()

    def algo(self, raw_name, where=None, source=None):
        """Verfahren registrieren und dessen bom-ref liefern."""
        c = classify.classify(raw_name)
        if c is None:
            return None
        a = self.algorithms.setdefault(c["name"], dict(c, occurrences=set(), sources=set(),
                                                         raw_names=set()))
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
