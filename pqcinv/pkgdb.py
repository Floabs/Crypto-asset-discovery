"""Distribution detection and package ownership across Linux families.

Supported package databases (read-only, no package manager is ever invoked to change state):
  dpkg   Debian, Ubuntu, Kali, Parrot, Mint ...   /var/lib/dpkg/info/*.list, dpkg-query
  rpm    Fedora, RHEL, Rocky, Alma, SUSE ...       rpm -qa --qf (one call builds the index)
  pacman Arch, Manjaro ...                         /var/lib/pacman/local/*/{desc,files}
  apk    Alpine                                    /lib/apk/db/installed

Every backend yields the same two maps: file path -> package, package -> version.
`root` points the parsers at an unpacked image or fixture tree; every file is read through a confining
RootFS (openspec change 0008), so symlinks in the tree never lead to the host's package database.
"""
import os
import re
import subprocess

from .rootfs import RootFS

FAMILIES = {
    "debian": ("debian", "ubuntu", "kali", "parrot", "linuxmint", "raspbian", "pop", "elementary", "devuan"),
    "rhel": ("fedora", "rhel", "centos", "rocky", "almalinux", "ol", "amzn", "nobara"),
    "suse": ("opensuse", "opensuse-leap", "opensuse-tumbleweed", "sles", "suse", "sle-micro"),
    "arch": ("arch", "manjaro", "endeavouros", "garuda", "artix"),
    "alpine": ("alpine", "postmarketos"),
}
PURL_TYPE = {"dpkg": "deb", "rpm": "rpm", "pacman": "alpm", "apk": "apk"}


def read_os_release(root="/"):
    fs = root if isinstance(root, RootFS) else RootFS(root)
    for p in ("/etc/os-release", "/usr/lib/os-release"):
        txt = fs.read_text(p, limit=256 * 1024)
        if txt is not None:
            return dict(re.findall(r'^([A-Z_]+)="?([^"\n]*)"?$', txt, re.M))
    return {}


def family_of(osr):
    ids = [osr.get("ID", "").lower()] + osr.get("ID_LIKE", "").lower().split()
    for i in ids:
        for fam, members in FAMILIES.items():
            if i in members or i.startswith(members):
                return fam
    return "unknown"


RPMDB_DIRS = ("/usr/lib/sysimage/rpm", "/var/lib/rpm")


def detect_backend(root="/"):
    """Package database actually present (more reliable than os-release on derivatives)."""
    fs = root if isinstance(root, RootFS) else RootFS(root)
    if fs.isdir("/var/lib/dpkg/info"):
        return "dpkg"
    if fs.isdir("/var/lib/pacman/local"):
        return "pacman"
    if fs.isfile("/lib/apk/db/installed"):
        return "apk"
    if any(fs.isdir(d) for d in RPMDB_DIRS):
        return "rpm"
    return None


class PackageDB:
    def __init__(self, root="/", backend=None, runner=None, tmpdir=None):
        self.tmpdir = tmpdir            # where image mode copies an rpm database (Context: private temp dir)
        self.fs = root if isinstance(root, RootFS) else RootFS(root)
        self.root = self.fs.root
        self.backend = backend or detect_backend(self.fs)

        self.runner = runner            # callable(cmd) -> stdout, for logging via Context.run
        self._files = None
        self._versions = None

    # ------------------------------------------------------------------ index
    def _load(self):
        if self._files is not None:
            return
        self._files, self._versions = {}, {}
        loader = {"dpkg": self._load_dpkg, "rpm": self._load_rpm, "pacman": self._load_pacman,
                  "apk": self._load_apk}.get(self.backend)
        if loader:
            loader()

    def _run(self, cmd):
        if self.runner:
            return self.runner(cmd)
        try:
            return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=300,
                                  stdin=subprocess.DEVNULL).stdout
        except (OSError, subprocess.SubprocessError):
            return ""

    def _lines(self, path):
        txt = self.fs.read_text(path)
        return txt.splitlines() if txt is not None else []

    def _load_dpkg(self):
        fs = self.fs
        try:
            names = sorted(n for n in fs.listdir("/var/lib/dpkg/info") if n.endswith(".list"))
        except OSError:
            names = []
        for n in names:
            pkg = n[:-5].split(":")[0]
            for line in self._lines("/var/lib/dpkg/info/" + n):
                self._files[line] = pkg
        for block in (fs.read_text("/var/lib/dpkg/status") or "").split("\n\n"):
            p = re.search(r"^Package: (\S+)", block, re.M)
            v = re.search(r"^Version: (\S+)", block, re.M)
            st = re.search(r"^Status: .* installed$", block, re.M)
            if p and v and st:
                self._versions[p.group(1)] = v.group(1)

    def _rpm_copy(self):
        """Image mode: private copy of the image's rpm database (regular files only, read through RootFS).

        rpm must never open the database inside the image: sqlite writes -shm/-wal files next to it (invariant 1)
        and would follow a symlinked rpmdb.sqlite out of the tree. Returns the copy's directory or None."""
        import shutil
        import tempfile
        for d in RPMDB_DIRS:
            if not self.fs.isdir(d):
                continue
            dst = tempfile.mkdtemp(prefix="pqcinv-rpmdb-", dir=self.tmpdir)
            try:
                names = sorted(self.fs.listdir(d))
            except OSError:
                names = []
            for n in names:
                src = d + "/" + n
                if self.fs.islink(src) or not self.fs.isfile(src):
                    continue          # a symlinked database file could point at the host's rpmdb
                try:
                    with self.fs.open(src, "rb") as fi, open(os.path.join(dst, n), "wb") as fo:
                        shutil.copyfileobj(fi, fo, 1024 * 1024)
                except OSError:
                    continue
            return dst
        return None

    def _load_rpm(self):
        copy = None
        if self.fs.live:
            extra = []
        else:
            copy = self._rpm_copy()
            if copy is None:
                return
            extra = ["--dbpath", copy]
        try:
            out = self._run(["rpm"] + extra + ["-qa", "--qf", "[%{FILENAMES}\\t%{=NAME}\\n]"])
            for line in out.splitlines():
                path, _, name = line.rpartition("\t")
                if path:
                    self._files[path] = name
            for line in self._run(["rpm"] + extra + ["-qa", "--qf", "%{NAME}\\t%{VERSION}-%{RELEASE}\\n"]).splitlines():
                name, _, ver = line.partition("\t")
                if name:
                    self._versions[name] = ver
        finally:
            if copy:
                import shutil
                shutil.rmtree(copy, ignore_errors=True)

    def _load_pacman(self):
        fs = self.fs
        try:
            dirs = sorted(fs.listdir("/var/lib/pacman/local"))
        except OSError:
            dirs = []
        for d in dirs:
            base = "/var/lib/pacman/local/" + d
            desc, files = fs.read_text(base + "/desc"), fs.read_text(base + "/files")
            if desc is None or files is None:
                continue
            name = re.search(r"%NAME%\n(.+)", desc)
            ver = re.search(r"%VERSION%\n(.+)", desc)
            if not name:
                continue
            name = name.group(1).strip()
            self._versions[name] = ver.group(1).strip() if ver else ""
            m = re.search(r"%FILES%\n(.*?)(?:\n\n|\Z)", files, re.S)
            for rel in (m.group(1).splitlines() if m else []):
                if rel and not rel.endswith("/"):
                    self._files["/" + rel] = name

    def _load_apk(self):
        data = self.fs.read_text("/lib/apk/db/installed")
        if data is None:
            return
        for block in data.split("\n\n"):
            name = ver = d = None
            for line in block.splitlines():
                k, _, v = line.partition(":")
                if k == "P":
                    name = v
                elif k == "V":
                    ver = v
                elif k == "F":
                    d = v
                elif k == "R" and name and d is not None:
                    self._files["/%s/%s" % (d, v)] = name
            if name:
                self._versions[name] = ver or ""

    # ------------------------------------------------------------------ queries
    def owner(self, path):
        self._load()
        p = self._files.get(path)
        if p is None:
            real = self.fs.realpath(path)
            p = self._files.get(real)
            # usrmerge: /lib -> /usr/lib, /bin -> /usr/bin (Debian, Fedora, Arch)
            if p is None and real.startswith("/usr/"):
                p = self._files.get(real[4:])
            if p is None and path.startswith(("/lib", "/bin", "/sbin")):
                p = self._files.get("/usr" + path)
        return p or ""

    def version(self, pkg):
        self._load()
        return self._versions.get(pkg, "")

    def versions(self):
        self._load()
        return dict(self._versions)

    def purl(self, pkg, distro, arch=""):
        t = PURL_TYPE.get(self.backend)
        if not t or not pkg:
            return ""
        ver = self.version(pkg)
        q = "?arch=%s" % arch if arch else ""
        if distro:
            q += ("&" if q else "?") + "distro=%s" % distro if t in ("rpm", "apk") else ""
        return "pkg:%s/%s/%s%s%s" % (t, distro or "linux", pkg, "@" + ver if ver else "", q)
