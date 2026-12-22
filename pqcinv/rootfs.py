"""File-system access confined to a scanned root (openspec change 0008-container-image-scan).

Scanners address files by absolute paths *as seen by the scanned system* ("guest paths", e.g.
``/etc/ssh/sshd_config``) and do every file-system access through a ``RootFS``:

* Host mode (root ``/``, the default): every method is the plain ``os`` call, so a host scan behaves exactly
  as before.
* Image mode (root = an unpacked container image or root filesystem): paths are resolved like
  ``openat2(RESOLVE_IN_ROOT)``. Absolute symlink targets restart at the root, ``..`` never leaves it, more
  than ``MAX_LINKS`` symlinks make a path unresolvable, and only regular files are opened (a FIFO would block,
  a device node inside an image is the *host's* device). A file outside the root is never read or listed.

The image is untrusted input: whoever built it controls every symlink and special file in it.
"""
import contextlib
import fnmatch
import glob as _glob
import os
import re
import shutil
import stat
import tempfile
from collections import deque

MAX_LINKS = 40          # Linux MAXSYMLINKS
MAX_STEPS = 4096        # path components processed per resolution (long symlink targets amplify the work)
MAX_TEXT = 64 * 1024 * 1024     # default cap of read_text: a sparse 100 GB file in an image must not exhaust memory
MAX_TOOL_FILE = 256 * 1024 * 1024
# Output directories of pqc-inventory (scan, merge, diff, ssh) carry this marker file. Later scans do not walk
# them: a previous report or CBOM is not crypto material of the host and would otherwise be reported again
# (change 0017). Outputs written before the marker existed are recognised by cbom.cdx.json + summary.json.
OUTPUT_MARKER = ".pqc-inventory-output"
_LEGACY_OUTPUT = ("cbom.cdx.json", "summary.json")
_DIFF_OUTPUT = {"diff.md", "diff.json"}
_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)


class RootFS:
    def __init__(self, root="/", exclude=(), meta=None):
        # canonical root: exclusions (output/temp dir) and syft paths compare against real paths
        self.root = os.path.realpath(os.path.abspath(root or "/"))
        self.live = self.root == "/"
        self._exclude = set()
        self.exclude(*exclude)
        self._names = None
        # image archives (0013): the image's own mode bits, uid, gid and mtime per host path; on disk the unpacked
        # files are private to the scanning user, so lstat/stat report these values instead
        self._meta = meta or None
        self.steps = 0          # path components processed by resolve() so far (work accounting, 0013)
        self.skipped_outputs = set()    # guest paths of earlier pqc-inventory outputs not walked (0017)
        self._output_cache = {}

    # ------------------------------------------------------------------ paths
    def exclude(self, *host_dirs):
        """Host directories never walked (output and temp directory of the scan itself)."""
        for d in host_dirs:
            if d:
                self._exclude.update((os.path.abspath(d), os.path.realpath(d)))

    def resolve(self, path, follow=True):
        """Guest path -> host path confined to the root, or None if it cannot be resolved (symlink loop).

        ``follow=False`` leaves a symlink in the last component unresolved (lstat semantics). A path with a
        missing component resolves to a host path that does not exist."""
        if self.live:
            return path
        parts = deque(p for p in path.split("/"))
        done = []
        links = 0
        steps = 0
        while parts:
            c = parts.popleft()
            steps += 1
            if steps > MAX_STEPS:
                self.steps += steps
                return None
            if c in ("", "."):
                continue
            if c == "..":
                if done:
                    done.pop()
                continue
            cand = os.path.join(self.root, *done, c)
            try:
                st = os.lstat(cand)
            except OSError:
                # missing (or unreadable) component: nothing below it can be followed either, so keep
                # resolving; a later '..' climbs back and resolution continues from there
                done.append(c)
                continue
            if stat.S_ISLNK(st.st_mode) and (follow or parts):
                links += 1
                if links > MAX_LINKS:
                    self.steps += steps
                    return None
                try:
                    target = os.readlink(cand)
                except OSError:
                    return None
                if target.startswith("/"):
                    done = []
                parts.extendleft(reversed(target.split("/")))
                continue
            done.append(c)
        self.steps += steps
        return os.path.join(self.root, *done) if done else self.root

    def guest(self, host_path):
        """Host path below the root -> guest path (lexical)."""
        if self.live:
            return host_path
        rel = os.path.relpath(os.path.abspath(host_path), self.root)
        if rel == ".":
            return "/"
        if rel == ".." or rel.startswith("../"):
            raise ValueError("path outside the scanned root: %s" % host_path)
        return "/" + rel

    def host(self, path):
        """Confined host path for handing a regular file to a host tool (readelf, openssl, ssh-keygen ...).
        Returns None when the path does not resolve to a regular file inside the root."""
        if self.live:
            return path
        hp = self.resolve(path)
        try:
            return hp if hp and stat.S_ISREG(os.lstat(hp).st_mode) else None
        except OSError:
            return None

    def realpath(self, path):
        """Canonical guest path (symlinks resolved inside the root)."""
        if self.live:
            return os.path.realpath(path)
        hp = self.resolve(path)
        return self.guest(hp) if hp else path

    # ------------------------------------------------------------------ queries
    def _st(self, hp):
        st = os.lstat(hp)
        m = self._meta.get(hp) if self._meta else None
        if m is None:
            return st
        mode, uid, gid, mtime = m
        t = list(st[:10])
        t[0] = stat.S_IFMT(st.st_mode) | (mode & 0o7777)
        t[4], t[5], t[8] = uid, gid, mtime
        return os.stat_result(t)

    def lstat(self, path):
        if self.live:
            return os.lstat(path)
        hp = self.resolve(path, follow=False)
        if hp is None:
            raise OSError("symlink loop: %s" % path)
        return self._st(hp)

    def stat(self, path):
        if self.live:
            return os.stat(path)
        hp = self.resolve(path)
        if hp is None:
            raise OSError("symlink loop: %s" % path)
        return self._st(hp)

    def exists(self, path):
        if self.live:
            return os.path.exists(path)
        hp = self.resolve(path)
        return bool(hp) and os.path.lexists(hp)

    def isfile(self, path):
        if self.live:
            return os.path.isfile(path)
        try:
            return stat.S_ISREG(self.stat(path).st_mode)
        except OSError:
            return False

    def isdir(self, path):
        if self.live:
            return os.path.isdir(path)
        try:
            return stat.S_ISDIR(self.stat(path).st_mode)
        except OSError:
            return False

    def islink(self, path):
        if self.live:
            return os.path.islink(path)
        try:
            return stat.S_ISLNK(self.lstat(path).st_mode)
        except OSError:
            return False

    def getsize(self, path):
        return self.stat(path).st_size

    def readable(self, path):
        if self.live:
            return os.access(path, os.R_OK)
        hp = self.host(path)
        return bool(hp) and os.access(hp, os.R_OK)

    def listdir(self, path):
        if self.live:
            return os.listdir(path)
        hp = self.resolve(path)
        if hp is None or not os.path.isdir(hp) or os.path.islink(hp):
            raise OSError("not a directory inside the root: %s" % path)
        return os.listdir(hp)

    # ------------------------------------------------------------------ reading
    def open(self, path, mode="r", **kw):
        """Open a file for reading. Image mode: regular files inside the root only."""
        if any(m in mode for m in "wax+"):
            raise ValueError("RootFS is read-only")
        if self.live:
            return open(path, mode, **kw)
        hp = self.resolve(path)
        if hp is None:
            raise OSError("symlink loop: %s" % path)
        if not stat.S_ISREG(os.lstat(hp).st_mode):
            raise OSError("not a regular file: %s" % path)
        fd = os.open(hp, _OPEN_FLAGS)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("not a regular file: %s" % path)
            if hasattr(os, "set_blocking"):
                os.set_blocking(fd, True)
            return os.fdopen(fd, mode, **kw)
        except BaseException:
            os.close(fd)
            raise

    def read_text(self, path, limit=MAX_TEXT):
        """Whole file as text (errors replaced); None if unreadable, not a regular file or larger than ``limit``."""
        try:
            with self.open(path, "rb") as f:
                try:
                    if limit and os.fstat(f.fileno()).st_size > limit:
                        return None
                except OSError:
                    return None
                data = f.read(limit + 1) if limit else f.read()
        except (OSError, ValueError):
            return None
        if limit and len(data) > limit:
            return None
        return data.decode("utf-8", errors="replace")

    @contextlib.contextmanager
    def tool_file(self, path, tmpdir, limit=MAX_TOOL_FILE):
        """Path to hand a file to a host tool (ssh-keygen, openssl, keytool, gpg, klist, readelf).

        Host mode: the path itself. Image mode: a private copy in its own empty directory below ``tmpdir``,
        because tools open more than the file they are given (ssh-keygen reads ``<file>.pub``) and follow
        symlinks there. Yields None when the file is not a regular file inside the root."""
        if self.live:
            yield path
            return
        d = tempfile.mkdtemp(prefix="pqcinv-file-", dir=tmpdir)
        try:
            dst = os.path.join(d, os.path.basename(path.rstrip("/")) or "file")
            try:
                with self.open(path, "rb") as fi:
                    if os.fstat(fi.fileno()).st_size > limit:
                        raise OSError("file too large for a tool copy: %s" % path)
                    with open(dst, "wb") as fo:
                        shutil.copyfileobj(fi, fo, 1024 * 1024)
                os.chmod(dst, 0o600)
            except (OSError, ValueError):
                dst = None
            yield dst
        finally:
            shutil.rmtree(d, ignore_errors=True)

    # ------------------------------------------------------------------ traversal
    def walk(self, top):
        """os.walk(top, followlinks=False) yielding guest paths under the requested prefix."""
        if self.live:
            for dp, dns, fns in os.walk(top, followlinks=False):
                if is_scan_output(fns, dns):
                    self.skipped_outputs.add(dp)
                    dns[:] = []
                    continue
                self._prune(dp, dns)
                yield dp, dns, fns
            return
        start = self.resolve(top)
        if not start or os.path.islink(start) or not os.path.isdir(start):
            return
        prefix = top.rstrip("/") or "/"
        for dp, dns, fns in os.walk(start, followlinks=False):
            rel = os.path.relpath(dp, start)
            gdp = prefix if rel == "." else os.path.join(prefix, rel)
            # os.walk classifies a symlink by following it on the HOST (absolute targets!): re-classify inside the
            # root. Symlinked directories stay in dirnames (like os.walk) but are never descended (followlinks=False).
            d2, f2 = [], []
            for n in dns + fns:
                try:
                    st = os.lstat(os.path.join(dp, n))
                except OSError:
                    f2.append(n)
                    continue
                if stat.S_ISDIR(st.st_mode) or (stat.S_ISLNK(st.st_mode) and self.isdir(os.path.join(gdp, n))):
                    d2.append(n)
                else:
                    f2.append(n)
            dns[:], fns[:] = d2, f2
            if is_scan_output(fns, dns):
                self.skipped_outputs.add(gdp)
                dns[:] = []
                continue
            self._prune(dp, dns)
            yield gdp, dns, fns

    def in_scan_output(self, path):
        """True if the guest path lies in an excluded directory (this scan's output/temp dir) or in an earlier
        pqc-inventory output directory. For results of external tools (gitleaks) that walk the tree themselves."""
        d = os.path.dirname(path.rstrip("/")) or "/"
        seen = []
        hit = None
        while True:
            if d in self._output_cache:
                hit = self._output_cache[d]
                break
            seen.append(d)
            host = d if self.live else self.resolve(d)
            if host and (os.path.abspath(host) in self._exclude or os.path.realpath(host) in self._exclude):
                hit = ""            # this scan's own output/temp directory: dropped, not reported
                break
            if host and (os.path.isfile(os.path.join(host, OUTPUT_MARKER))
                         or all(os.path.isfile(os.path.join(host, n)) for n in _LEGACY_OUTPUT)
                         or _is_diff_output(host)):
                hit = d
                break
            parent = os.path.dirname(d)
            if parent == d:
                break
            d = parent
        for x in seen:
            self._output_cache[x] = hit
        if hit:
            self.skipped_outputs.add(hit)
        return hit is not None

    def _prune(self, dp, dns):
        if self._exclude:
            dns[:] = [d for d in dns if os.path.join(dp, d) not in self._exclude]

    def glob(self, pattern, recursive=False):
        """Sorted guest paths matching an absolute guest glob pattern."""
        if self.live:
            return sorted(_glob.glob(pattern, recursive=recursive))
        out = set()
        self._glob("/", [p for p in pattern.split("/") if p], recursive, out)
        return sorted(out)

    def _glob(self, base, parts, recursive, out):
        if not parts:
            if self.exists(base):
                out.add(base)
            return
        head, rest = parts[0], parts[1:]
        if recursive and head == "**":
            self._glob(base, rest, recursive, out)              # zero directories
            for dp, dns, _ in self.walk(base):
                dns[:] = [d for d in dns if not d.startswith(".")]      # like glob: no hidden directories
                for d in dns:
                    self._glob(os.path.join(dp, d), rest, recursive, out)
            return
        if not _glob.has_magic(head):
            self._glob(os.path.join(base, head), rest, recursive, out)
            return
        try:
            names = self.listdir(base)
        except OSError:
            return
        for n in names:
            if n.startswith(".") and not head.startswith("."):
                continue
            if fnmatch.fnmatchcase(n, head):
                p = os.path.join(base, n)
                if rest and not self.isdir(p):
                    continue
                self._glob(p, rest, recursive, out)

    # ------------------------------------------------------------------ owners
    def owner_names(self, uid, gid):
        """User and group name. Image mode: from the image's /etc/passwd and /etc/group."""
        if self.live:
            import grp
            import pwd
            try:
                user = pwd.getpwuid(uid).pw_name
            except KeyError:
                user = str(uid)
            try:
                group = grp.getgrgid(gid).gr_name
            except KeyError:
                group = str(gid)
            return user, group
        if self._names is None:
            self._names = (self._idmap("/etc/passwd"), self._idmap("/etc/group"))
        return self._names[0].get(uid, str(uid)), self._names[1].get(gid, str(gid))

    def _idmap(self, path):
        m = {}
        for line in (self.read_text(path, limit=4 * 1024 * 1024) or "").splitlines():
            f = line.split(":")
            if len(f) >= 3 and re.match(r"^\d+$", f[2]) and f[0]:
                m.setdefault(int(f[2]), f[0])
        return m


def is_scan_output(names, dirs=()):
    """A directory listing (file and directory names) that belongs to a pqc-inventory output directory.

    `diff -o` may write into any existing directory (0019): only one that holds nothing else counts as its output."""
    names = set(names)
    return (OUTPUT_MARKER in names or all(n in names for n in _LEGACY_OUTPUT)
            or (names == _DIFF_OUTPUT and not dirs))


def _is_diff_output(host):
    try:
        return set(os.listdir(host)) == _DIFF_OUTPUT if os.path.isfile(os.path.join(host, "diff.json")) else False
    except OSError:
        return False


def mark_output(directory):
    """Write the output marker into a pqc-inventory output directory (best effort)."""
    try:
        with open(os.path.join(directory, OUTPUT_MARKER), "w", encoding="utf-8") as f:
            f.write("pqc-inventory output directory: later pqc-inventory scans do not scan this directory.\n")
    except OSError:
        pass
