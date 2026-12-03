"""Distribution detection and package ownership across Linux families.

Supported package databases (read-only, no package manager is ever invoked to change state):
  dpkg   Debian, Ubuntu, Kali, Parrot, Mint ...   /var/lib/dpkg/info/*.list, dpkg-query
  rpm    Fedora, RHEL, Rocky, Alma, SUSE ...       rpm -qa --qf (one call builds the index)
  pacman Arch, Manjaro ...                         /var/lib/pacman/local/*/{desc,files}
  apk    Alpine                                    /lib/apk/db/installed

Every backend yields the same two maps: file path -> package, package -> version.
`root` allows tests to point the parsers at a fixture tree.
"""
import glob
import os
import re
import subprocess

FAMILIES = {
    "debian": ("debian", "ubuntu", "kali", "parrot", "linuxmint", "raspbian", "pop", "elementary", "devuan"),
    "rhel": ("fedora", "rhel", "centos", "rocky", "almalinux", "ol", "amzn", "nobara"),
    "suse": ("opensuse", "opensuse-leap", "opensuse-tumbleweed", "sles", "suse", "sle-micro"),
    "arch": ("arch", "manjaro", "endeavouros", "garuda", "artix"),
    "alpine": ("alpine", "postmarketos"),
}
PURL_TYPE = {"dpkg": "deb", "rpm": "rpm", "pacman": "alpm", "apk": "apk"}


def read_os_release(root="/"):
    for p in ("etc/os-release", "usr/lib/os-release"):
        try:
            with open(os.path.join(root, p), encoding="utf-8", errors="replace") as f:
                return dict(re.findall(r'^([A-Z_]+)="?([^"\n]*)"?$', f.read(), re.M))
        except OSError:
            continue
    return {}


def family_of(osr):
    ids = [osr.get("ID", "").lower()] + osr.get("ID_LIKE", "").lower().split()
    for i in ids:
        for fam, members in FAMILIES.items():
            if i in members or i.startswith(members):
                return fam
    return "unknown"


def detect_backend(root="/"):
    """Package database actually present (more reliable than os-release on derivatives)."""
    j = lambda p: os.path.join(root, p)
    if os.path.isdir(j("var/lib/dpkg/info")):
        return "dpkg"
    if os.path.isdir(j("var/lib/pacman/local")):
        return "pacman"
    if os.path.isfile(j("lib/apk/db/installed")):
        return "apk"
    if os.path.isdir(j("var/lib/rpm")) or os.path.isdir(j("usr/lib/sysimage/rpm")):
        return "rpm"
    return None


class PackageDB:
    def __init__(self, root="/", backend=None, runner=None):
        self.root = root
        self.backend = backend or detect_backend(root)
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

    def _load_dpkg(self):
        for lst in glob.glob(os.path.join(self.root, "var/lib/dpkg/info/*.list")):
            pkg = os.path.basename(lst)[:-5].split(":")[0]
            try:
                with open(lst, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        self._files[line.rstrip("\n")] = pkg
            except OSError:
                pass
        status = os.path.join(self.root, "var/lib/dpkg/status")
        try:
            with open(status, encoding="utf-8", errors="replace") as f:
                for block in f.read().split("\n\n"):
                    p = re.search(r"^Package: (\S+)", block, re.M)
                    v = re.search(r"^Version: (\S+)", block, re.M)
                    s = re.search(r"^Status: .* installed$", block, re.M)
                    if p and v and s:
                        self._versions[p.group(1)] = v.group(1)
        except OSError:
            pass

    def _load_rpm(self):
        args = ["rpm", "-qa", "--qf", "[%{FILENAMES}\\t%{=NAME}\\n]"]
        if self.root != "/":
            args[1:1] = ["--root", self.root]
        for line in self._run(args).splitlines():
            path, _, name = line.rpartition("\t")
            if path:
                self._files[path] = name
        args = ["rpm", "-qa", "--qf", "%{NAME}\\t%{VERSION}-%{RELEASE}\\n"]
        if self.root != "/":
            args[1:1] = ["--root", self.root]
        for line in self._run(args).splitlines():
            name, _, ver = line.partition("\t")
            if name:
                self._versions[name] = ver

    def _load_pacman(self):
        for d in glob.glob(os.path.join(self.root, "var/lib/pacman/local/*/")):
            try:
                desc = open(os.path.join(d, "desc"), encoding="utf-8", errors="replace").read()
                files = open(os.path.join(d, "files"), encoding="utf-8", errors="replace").read()
            except OSError:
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
        try:
            data = open(os.path.join(self.root, "lib/apk/db/installed"), encoding="utf-8", errors="replace").read()
        except OSError:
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
            real = os.path.realpath(path)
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
