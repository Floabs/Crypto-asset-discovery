"""Image archives and OCI layouts as scan input (openspec change 0013-oci-image-input).

``unpack(path, staging)`` turns an image *file* into the directory that the 0008 image scan (``--root``) reads:

* Input, detected by content: an OCI image layout (directory with ``oci-layout`` + ``index.json``, or a tar of
  it, as written by ``skopeo copy ... oci:`` / ``oci-archive:``, ``podman save --format oci-*`` and
  ``docker save`` >= 25) or a Docker archive (``manifest.json``, as written by ``docker save`` / ``podman save``),
  as a directory or a tar (optionally gzip/bzip2/xz compressed).
* Every blob is checked against its descriptor digest and every decompressed layer against the config's
  ``rootfs.diff_ids``.
* Layers are applied in order (containerd applier semantics) into ``staging``. The archive is untrusted: names
  are clamped to the image root, parent symlinks are resolved *inside* the tree (``RootFS.resolve``), the final
  component is never followed, hardlinks only target files inside the tree, device nodes / FIFOs / sockets are
  never created, set-id bits never reach the disk. Whiteouts (``.wh.<name>``, ``.wh..wh..opq``) remove
  lower-layer content only, whatever order the entries of a layer come in.
* On disk every directory is 0700 and every file 0600 (0700 if executable), so an unprivileged scan can read
  everything; the image's own mode, uid, gid and mtime are returned as a map that ``RootFS(meta=...)`` reports.

Nothing from the image is executed. Only the standard library is needed; zstd layers additionally need Python
>= 3.14 (``compression.zstd``) or the optional ``zstd`` tool.
"""
import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile

from .rootfs import RootFS

MAX_JSON = 4 * 1024 * 1024            # index.json, manifests, manifest.json
MAX_CONFIG = 16 * 1024 * 1024         # image config (history can be long)
MAX_ENTRIES = 2000000                 # tar entries over all layers (inode bomb)
MAX_LAYERS = 1000
MAX_CANDIDATES = 256
MAX_ARCHIVE_MEMBERS = 200000          # members of the outer archive (docker save has a handful)
MAX_INDEX_DEPTH = 4
DEFAULT_MAX_BYTES = 16 * 1024 ** 3
MAX_EXT_HEADER = 1024 * 1024          # PAX / GNU long-name header: tarfile reads it into memory in one piece
MAX_DEPTH = 256                       # path components below the image root (recursive rmtree on Python < 3.13)
STREAM_SLACK = 256 * 1024 * 1024      # decompressed bytes allowed on top of --image-max-gb (tar headers, padding)
WORK_PER_ENTRY = 64                   # path-resolution steps per tar entry on average (symlink amplification)
CHUNK = 1024 * 1024

OCI_INDEX = ("application/vnd.oci.image.index.v1+json",
             "application/vnd.docker.distribution.manifest.list.v2+json")
OCI_MANIFEST = ("application/vnd.oci.image.manifest.v1+json",
                "application/vnd.docker.distribution.manifest.v2+json")
DIGEST_RX = re.compile(r"\A(sha256:[a-f0-9]{64}|sha512:[a-f0-9]{128})\Z")
ARCH_ALIASES = {"x86_64": "amd64", "x86-64": "amd64", "aarch64": "arm64", "i386": "386", "i686": "386",
                "armhf": "arm", "armel": "arm"}
# config architecture -> ELF machine name as used in system_info (cli.ELF_MACHINE values)
ELF_ARCH = {"amd64": "x86_64", "arm64": "aarch64", "386": "i686", "arm": "arm", "ppc64le": "ppc64le",
            "ppc64": "ppc64", "s390x": "s390x", "riscv64": "riscv64", "mips": "mips", "loong64": "loongarch64"}
DIR_META = (0o755, 0, 0, 0)           # implicit directories (parents a layer did not list)
WH = ".wh."
WH_OPAQUE = ".wh..wh..opq"


class _SafeTarInfo(tarfile.TarInfo):
    """Refuses oversized extended headers before tarfile reads them into memory."""

    def _proc_member(self, tf):
        if self.type in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE, tarfile.GNUTYPE_LONGNAME,
                         tarfile.GNUTYPE_LONGLINK) and self.size > MAX_EXT_HEADER:
            raise tarfile.HeaderError("extended header of %d bytes" % self.size)
        return super()._proc_member(tf)


def _int(v, default=0):
    try:
        return int(v)
    except (TypeError, ValueError, OverflowError):
        return default


class ImageError(Exception):
    """Input that cannot be scanned. ``msgid`` is a German message id (pqcinv/i18n.py), ``args`` its values."""

    def __init__(self, msgid, *args):
        super().__init__(msgid % args if args else msgid)
        self.msgid = msgid
        self.args_ = args


# --------------------------------------------------------------------------------------------- helpers
def _norm_parts(name):
    """Archive path -> components inside the image root ('..' clamped at the root, like a runtime)."""
    out = []
    for p in name.split("/"):
        if p in ("", "."):
            continue
        if p == "..":
            if out:
                out.pop()
            continue
        out.append(p)
    return out


def _check_digest(d):
    if not isinstance(d, str) or not DIGEST_RX.match(d):
        raise ImageError("Ungueltiger Digest im Image: %s", str(d)[:80])
    return d


def _hasher(digest):
    return hashlib.new(digest.split(":", 1)[0])


class _Budget:
    """Byte budget shared by several readers (all layers of one image together)."""

    def __init__(self, n):
        self.left = n


class _Reader(io.RawIOBase):
    """Read-through wrapper: hashes what passes and enforces a byte cap (own and/or shared budget)."""

    def __init__(self, f, algo="sha256", cap=None, what="", budget=None):
        self.f, self.h, self.n, self.cap, self.what = f, hashlib.new(algo), 0, cap, what
        self.budget = budget

    def readable(self):
        return True

    def read(self, size=-1):
        b = self.f.read(size if size is not None and size >= 0 else CHUNK) if size != 0 else b""
        if size is None or size < 0:            # read all
            parts = [b]
            while b:
                b = self.f.read(CHUNK)
                parts.append(b)
            b = b"".join(parts)
        self.n += len(b)
        if self.budget is not None:
            self.budget.left -= len(b)
        if (self.cap is not None and self.n > self.cap) or (self.budget is not None and self.budget.left < 0):
            raise ImageError("Image zu gross: %s ueberschreitet die Grenze (--image-max-gb)", self.what)
        self.h.update(b)
        return b

    def readinto(self, buf):
        b = self.read(len(buf))
        buf[:len(b)] = b
        return len(b)

    def drain(self):
        while self.read(CHUNK):
            pass

    def digest(self):
        return "%s:%s" % (self.h.name, self.h.hexdigest())


# --------------------------------------------------------------------------------------------- sources
class _DirSource:
    """Image directory, read through RootFS: symlinks re-rooted, only regular files opened."""

    def __init__(self, path):
        self.fs = RootFS(path)
        self.kind = "dir"

    def exists(self, name):
        return self.fs.isfile("/" + "/".join(_norm_parts(name)))

    def open(self, name):
        try:
            return self.fs.open("/" + "/".join(_norm_parts(name)), "rb")
        except (OSError, ValueError):
            raise ImageError("Datei fehlt im Image: %s", name)

    def close(self):
        pass


class _TarSource:
    """Image tar (docker save, oci-archive), members resolved inside the archive only."""

    def __init__(self, path, label=None):
        self.kind = "tar"
        label = label or path
        try:
            self.tf = tarfile.open(path, "r:", tarinfo=_SafeTarInfo)
        except (tarfile.TarError, OSError, EOFError, lzma.LZMAError, zlib_error()) as ex:
            raise ImageError("Kein Image-Archiv (tar) und kein Image-Verzeichnis: %s (%s)", label, ex)
        self.members = {}
        n = 0
        try:
            while True:
                m = self.tf.next()
                if m is None:
                    break
                n += 1
                if n > MAX_ARCHIVE_MEMBERS:
                    raise ImageError("Image-Archiv hat mehr als %d Eintraege", MAX_ARCHIVE_MEMBERS)
                self.members["/".join(_norm_parts(m.name))] = m
        except (tarfile.TarError, OSError, EOFError, lzma.LZMAError, zlib_error()) as ex:
            raise ImageError("Image-Archiv beschaedigt: %s (%s)", label, ex)

    def exists(self, name):
        m = self.members.get("/".join(_norm_parts(name)))
        return m is not None and (m.isfile() or m.issym() or m.islnk())

    def open(self, name):
        m = self.members.get("/".join(_norm_parts(name)))
        if m is None:
            raise ImageError("Datei fehlt im Image: %s", name)
        try:
            f = self.tf.extractfile(m)
        except (KeyError, tarfile.TarError, OSError, RecursionError):      # symlink members pointing at each other
            f = None
        if f is None:
            raise ImageError("Datei fehlt im Image: %s", name)
        return f

    def close(self):
        self.tf.close()


def zlib_error():
    import zlib
    return zlib.error


def _read_json(src, name, digest=None, cap=MAX_JSON):
    with src.open(name) as f:
        r = _Reader(f, digest.split(":", 1)[0] if digest else "sha256")
        data = r.read(cap + 1)
        if len(data) > cap:
            raise ImageError("%s ist zu gross (> %d MB)", name, cap // (1024 * 1024))
    if digest and r.digest() != digest:
        raise ImageError("Digest stimmt nicht: %s (erwartet %s, gelesen %s)", name, digest, r.digest())
    try:
        doc = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as ex:
        raise ImageError("%s ist kein gueltiges JSON (%s)", name, ex)
    return doc


def _blob(digest):
    algo, hexd = _check_digest(digest).split(":", 1)
    return "blobs/%s/%s" % (algo, hexd)


# --------------------------------------------------------------------------------------------- selection
def _platform_str(p):
    if not isinstance(p, dict) or not p.get("architecture"):
        return ""
    return "/".join(str(x) for x in (p.get("os") or "linux", p.get("architecture"), p.get("variant")) if x)


def _plat_tuple(s):
    parts = [x.strip().lower() for x in s.split("/") if x.strip()]
    if len(parts) == 1:                     # "arm64" -> linux/arm64
        parts = ["linux"] + parts
    if len(parts) >= 2:
        parts[1] = ARCH_ALIASES.get(parts[1], parts[1])
    return parts


def _ref_variants(r):
    r = r.strip()
    out = {r}
    for pre in ("docker.io/library/", "docker.io/", "localhost/"):
        if r.startswith(pre):
            out.add(r[len(pre):])
    last = r.rsplit("/", 1)[-1]
    if "@" not in r and ":" not in last:
        out |= {v + ":latest" for v in list(out)}
    return out


class _Candidate:
    def __init__(self, names, digest=None, platform="", config=None, layers=None, diff_ids=None, mt=None):
        self.names = [n for n in names if n]
        self.digest = digest
        self.platform = platform
        self.config = config            # (archive name, digest or None)
        self.layers = layers            # list of (archive name, digest or None, media type)
        self.diff_ids = diff_ids
        self.mt = mt
        self.cfg = None
        self.digests = [d for d in (digest,) if d]   # every digest that names this image (index, manifest, config)

    def label(self):
        return "%s [%s] %s" % (", ".join(self.names) or "-", self.platform or "?", (self.digest or "")[:19])


def _oci_candidates(src):
    idx = _read_json(src, "index.json")
    out = []

    def walk(doc, names, depth, parents=()):
        if depth > MAX_INDEX_DEPTH:
            raise ImageError("Image-Index zu tief verschachtelt")
        for d in (doc.get("manifests") or []) if isinstance(doc, dict) else []:
            if not isinstance(d, dict):
                continue
            ann = d.get("annotations") if isinstance(d.get("annotations"), dict) else {}
            if ann.get("vnd.docker.reference.type"):           # buildkit attestation manifests
                continue
            plat = d.get("platform") if isinstance(d.get("platform"), dict) else {}
            if plat.get("os") == "unknown" or plat.get("architecture") == "unknown":
                continue
            nm = list(names) + [ann.get("io.containerd.image.name"), ann.get("org.opencontainers.image.ref.name")]
            digest = _check_digest(d.get("digest"))
            if not src.exists(_blob(digest)):                  # e.g. other platforms of a multi-arch index
                continue
            mt = d.get("mediaType")
            if mt in OCI_INDEX:
                walk(_read_json(src, _blob(digest), digest), nm, depth + 1, parents + (digest,))
                continue
            man = _read_json(src, _blob(digest), digest)
            if not isinstance(man, dict):
                continue
            mt = mt or man.get("mediaType")
            if mt in OCI_INDEX or (not mt and "manifests" in man):
                walk(man, nm, depth + 1, parents + (digest,))
                continue
            if not isinstance(man.get("layers"), list) or not isinstance(man.get("config"), dict):
                continue
            if len(out) >= MAX_CANDIDATES:
                raise ImageError("Image-Archiv enthaelt mehr als %d Images", MAX_CANDIDATES)
            layers = []
            for ld in man["layers"]:
                if not isinstance(ld, dict):
                    raise ImageError("Image-Manifest %s hat kein erwartetes Format", digest)
                lmt = str(ld.get("mediaType") or "")
                ldg = _check_digest(ld.get("digest"))
                if "encrypted" in lmt:
                    raise ImageError("Verschluesselter Layer %s wird nicht unterstuetzt", ldg)
                layers.append((_blob(ldg), ldg, lmt))
            cd = _check_digest(man["config"].get("digest"))
            c = _Candidate([n for n in nm if isinstance(n, str)], digest, _platform_str(plat), (_blob(cd), cd), layers)
            c.digests = list(parents) + [digest, cd]      # docker images shows the index or the config digest
            out.append(c)

    walk(idx, [], 0)
    return out


def _docker_candidates(src):
    doc = _read_json(src, "manifest.json")
    if not isinstance(doc, list):
        raise ImageError("manifest.json hat kein erwartetes Format")
    out = []
    for e in doc[:MAX_CANDIDATES + 1]:
        if not isinstance(e, dict) or not isinstance(e.get("Layers"), list) or not e.get("Config"):
            continue
        if len(out) >= MAX_CANDIDATES:
            raise ImageError("Image-Archiv enthaelt mehr als %d Images", MAX_CANDIDATES)
        cname = str(e["Config"])
        m = re.search(r"(?:^|/)(?:blobs/sha256/)?([a-f0-9]{64})(?:\.json)?$", cname)
        cdig = "sha256:" + m.group(1) if m else None
        layers = []
        for ln in e["Layers"]:
            lm = re.search(r"(?:^|/)blobs/(sha256|sha512)/([a-f0-9]+)$", str(ln))
            layers.append((str(ln), "%s:%s" % lm.groups() if lm and DIGEST_RX.match("%s:%s" % lm.groups()) else None,
                           ""))
        names = [str(t) for t in (e.get("RepoTags") or []) if t]
        out.append(_Candidate(names, cdig, "", (cname, cdig), layers))
    return out


def _load_config(src, c):
    name, digest = c.config
    cfg = _read_json(src, name, digest, cap=MAX_CONFIG)
    if not isinstance(cfg, dict):
        raise ImageError("Image-Konfiguration %s hat kein erwartetes Format", name)
    c.cfg = cfg
    if not c.platform:
        c.platform = _platform_str(cfg)
    rootfs = cfg.get("rootfs") or {}
    ids = rootfs.get("diff_ids") if isinstance(rootfs, dict) else None
    if isinstance(ids, list):
        c.diff_ids = [_check_digest(x) for x in ids]
    elif any(d is None for _, d, _ in c.layers or []):
        raise ImageError("Image-Konfiguration %s ohne rootfs.diff_ids: Layer nicht pruefbar", name)
    if c.digest is None:                    # docker archive: identify the image by its config digest
        c.digest = digest


def select(cands, ref=None, platform=None, src=None):
    """The single candidate selected by ref and platform; ImageError listing the candidates otherwise."""
    if not cands:
        raise ImageError("Kein Image im Archiv gefunden")
    pool = list(cands)
    if ref:
        rv = _ref_variants(ref)
        if ref.startswith(("sha256:", "sha512:")) and len(ref) >= 14:
            pool = [c for c in pool if any(d.startswith(ref) for d in c.digests)]
        else:
            pool = [c for c in pool if any(rv & _ref_variants(n) for n in c.names)]
    for c in pool:
        if c.cfg is None and src is not None:
            _load_config(src, c)
    if platform:
        want = _plat_tuple(platform)
        pool = [c for c in pool if c.platform and _plat_tuple(c.platform)[:len(want)] == want]
    # one manifest listed under several names (docker save of two tags of the same image): same digest
    uniq = {}
    for c in pool:
        uniq.setdefault(c.digest or id(c), c)
    pool = list(uniq.values())
    if len(pool) == 1:
        return pool[0]
    listing = "; ".join(c.label() for c in cands)
    if not pool:
        raise ImageError("Kein Image passt zu --image-ref/--platform. Im Archiv: %s", listing)
    raise ImageError("Archiv enthaelt mehrere Images/Plattformen - mit --image-ref bzw. --platform waehlen: %s",
                     "; ".join(c.label() for c in pool))


# --------------------------------------------------------------------------------------------- layers
def _magic_stream(f):
    """(kind, stream) by magic bytes: gzip, bzip2, xz, zstd or plain tar."""
    b = f if hasattr(f, "peek") else io.BufferedReader(f, CHUNK)
    head = b.peek(6)[:6]
    if head[:2] == b"\x1f\x8b":
        return "gzip", b
    if head[:3] == b"BZh":
        return "bzip2", b
    if head[:6] == b"\xfd7zXZ\x00":
        return "xz", b
    if head[:4] == b"\x28\xb5\x2f\xfd":
        return "zstd", b
    return "tar", b


def _zstd_module():
    try:
        from compression import zstd           # Python >= 3.14
        return zstd
    except ImportError:
        return None


class Unpacker:
    """Applies layer tars into ``root`` (a fresh, private directory)."""

    def __init__(self, root, max_bytes=DEFAULT_MAX_BYTES, max_entries=MAX_ENTRIES, tmpdir=None):
        self.fs = RootFS(root)
        self.root = self.fs.root
        self.max_bytes = max_bytes
        self.max_entries = max_entries
        self.tmpdir = tmpdir
        self.bytes = 0
        self.entries = 0
        self.meta = {self.root: DIR_META}
        self.skipped = {}                   # reason -> count
        self.notes = []
        self.layer_paths = set()
        self.opaque_done = set()
        self.work_limit = WORK_PER_ENTRY * max_entries
        self.budget = None

    # .................................................................. bookkeeping
    def note(self, msg):
        self.notes.append(msg)

    def _skip(self, why):
        self.skipped[why] = self.skipped.get(why, 0) + 1

    def _touch(self, hp):
        """Mark hp and its parents as written by the current layer (whiteouts never remove them)."""
        while hp != self.root and hp not in self.layer_paths:
            self.layer_paths.add(hp)
            hp = os.path.dirname(hp)

    # .................................................................. paths
    def _dir(self, parts, create):
        """Host path of the directory ``parts`` (resolved inside the root); missing parts created if ``create``.
        None if it cannot be a directory (symlink loop, regular file in the way, missing and not created)."""
        hp = self.fs.resolve("/" + "/".join(parts))
        if self.fs.steps > self.work_limit:
            raise ImageError("Image zu aufwendig zu entpacken (Symlink-Ketten): mehr als %d Aufloesungsschritte",
                             self.work_limit)
        if hp is None:
            return None
        rel = os.path.relpath(hp, self.root)
        cur = self.root
        for c in ([] if rel == "." else rel.split("/")):
            cur = os.path.join(cur, c)
            try:
                st = os.lstat(cur)
            except FileNotFoundError:
                if not create:
                    return None
                os.mkdir(cur, 0o700)
                self.meta[cur] = DIR_META
                self._touch(cur)
                continue
            if not stat.S_ISDIR(st.st_mode):
                return None
        return cur

    def _remove(self, hp):
        try:
            st = os.lstat(hp)
        except FileNotFoundError:
            return
        if stat.S_ISDIR(st.st_mode):
            shutil.rmtree(hp)
        else:
            os.unlink(hp)

    # .................................................................. whiteouts
    def _opaque(self, d):
        # lower content below d is gone once; a second marker for d or below it in this layer has nothing left
        p = d
        while True:
            if p in self.opaque_done:
                return
            if p == self.root:
                break
            p = os.path.dirname(p)
        self.opaque_done.add(d)
        stack = [d]
        while stack:
            cur = stack.pop()
            try:
                names = os.listdir(cur)
            except OSError:
                continue
            for n in names:
                p = os.path.join(cur, n)
                if p in self.layer_paths:
                    if os.path.isdir(p) and not os.path.islink(p):
                        stack.append(p)
                    continue
                self._remove(p)

    # .................................................................. entries
    def _entry(self, tf, m):
        self.entries += 1
        if self.budget is not None:
            self.budget.left += 1536                 # header + padding of this entry do not count as image size
        if self.entries > self.max_entries:
            raise ImageError("Image hat mehr als %d Dateien (Schutz gegen Inode-Bomben)", self.max_entries)
        if "\x00" in m.name or "\x00" in (m.linkname or ""):
            self._skip("name")
            return
        parts = _norm_parts(m.name)
        if not parts:
            if m.isdir():
                self.meta[self.root] = (m.mode & 0o7777, _int(m.uid), _int(m.gid), _int(m.mtime))
            return
        if len(parts) > MAX_DEPTH:
            self._skip("depth")
            return
        base = parts[-1]
        if base.startswith(WH):
            parent = self._dir(parts[:-1], create=False)
            if parent is None:
                return
            if base == WH_OPAQUE:
                self._opaque(parent)
                self._touch(parent)
            elif not base.startswith(WH + WH):              # .wh..wh.plnk etc. (aufs internals): ignore
                name = base[len(WH):]
                if name in ("", ".", ".."):                 # ".wh..." would name the parent of the root
                    self._skip("name")
                    return
                target = os.path.join(parent, name)
                if os.path.dirname(target) != parent:
                    return
                if target not in self.layer_paths:
                    self._remove(target)
                elif os.path.isdir(target) and not os.path.islink(target):
                    # entries of this layer below it came first: drop only what the lower layers had there
                    self._opaque(target)
            return
        parent = self._dir(parts[:-1], create=True)
        if parent is None:
            self._skip("parent")
            return
        dest = os.path.join(parent, base)
        if dest.count("/") - self.root.count("/") > MAX_DEPTH:      # deep through symlinked parents
            self._skip("depth")
            return
        meta = (m.mode & 0o7777, _int(m.uid), _int(m.gid), _int(m.mtime))
        try:
            old = os.lstat(dest)
        except FileNotFoundError:
            old = None
        if m.isdir():
            if old is None or not stat.S_ISDIR(old.st_mode):
                if old is not None:
                    self._remove(dest)
                os.mkdir(dest, 0o700)
        elif m.isreg():
            if old is not None:
                self._remove(dest)
            self._write(dest, tf.extractfile(m), m.size, m.mode)
        elif m.issym():
            if not m.linkname or "\x00" in m.linkname:
                self._skip("symlink")
                return
            if old is not None:
                self._remove(dest)
            os.symlink(m.linkname, dest)
            meta = (0o777, _int(m.uid), _int(m.gid), _int(m.mtime))
        elif m.islnk():
            tparts = _norm_parts(m.linkname)
            tparent = self._dir(tparts[:-1], create=False) if tparts else None
            target = os.path.join(tparent, tparts[-1]) if tparent else None
            try:
                tst = os.lstat(target) if target else None
            except OSError:
                tst = None
            if target == dest:
                return
            if tst is None or not (stat.S_ISREG(tst.st_mode) or stat.S_ISLNK(tst.st_mode)):
                self._skip("hardlink")
                return
            if old is not None:
                self._remove(dest)
            if stat.S_ISLNK(tst.st_mode):
                os.symlink(os.readlink(target), dest)
            else:
                try:
                    os.link(target, dest, follow_symlinks=False)
                except OSError:
                    with open(target, "rb") as src:
                        self._write(dest, src, tst.st_size, 0o600)
            meta = self.meta.get(target, meta)
        else:                                               # char/block device, FIFO, socket, unknown
            self._skip("special")
            return
        self.meta[dest] = meta
        self._touch(dest)

    def _write(self, dest, src, size, mode):
        self.bytes += size
        if self.bytes > self.max_bytes:
            raise ImageError("Image zu gross: entpackt mehr als %d GB (--image-max-gb)", self.max_bytes // 1024 ** 3)
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as out:
            if src is not None:
                n = 0
                while True:
                    b = src.read(CHUNK)
                    if not b:
                        break
                    n += len(b)
                    if n > size:
                        raise ImageError("Layer-Eintrag groesser als angegeben: %s", os.path.basename(dest))
                    out.write(b)
        if mode & 0o111:
            os.chmod(dest, 0o700)

    # .................................................................. one layer
    def apply(self, stream, what):
        """Apply one uncompressed layer tar (a readable binary stream)."""
        self.layer_paths = set()
        self.opaque_done = set()
        if hasattr(stream, "peek") and not stream.peek(1):          # 0-byte layer: an empty layer, like containerd
            return
        try:
            with tarfile.open(fileobj=stream, mode="r|", tarinfo=_SafeTarInfo) as tf:
                for m in tf:
                    self._entry(tf, m)
        except ImageError:
            raise
        except (tarfile.TarError, EOFError, lzma.LZMAError, zlib_error(), OSError, ValueError, OverflowError) as ex:
            raise ImageError("Layer %s beschaedigt oder nicht lesbar (%s)", what, ex)

    def finish(self):
        self.meta = {k: v for k, v in self.meta.items() if os.path.lexists(k)}
        why = {"special": "Geraetedateien, FIFOs und Sockets", "hardlink": "Hardlinks ohne Ziel im Image",
               "parent": "Eintraege unter einer Datei statt einem Verzeichnis", "symlink": "leere Symlinks",
               "name": "Eintraege mit ungueltigem Namen (z. B. Whiteout .wh..)", "depth": "Eintraege tiefer als 256 Verzeichnisebenen"}
        for k in sorted(self.skipped):
            self.note("Image entpacken: %d %s nicht angelegt" % (self.skipped[k], why[k]))
        return self.meta


def _decompress(kind, b, what, tmpdir, tmpfiles):
    """(stream, None, zstd process or None) for an already sniffed stream ``b``."""
    if kind == "gzip":
        return gzip.GzipFile(fileobj=b, mode="rb"), None, None
    if kind == "bzip2":
        return bz2.BZ2File(b), None, None
    if kind == "xz":
        return lzma.LZMAFile(b), None, None
    if kind == "zstd":
        zm = _zstd_module()
        if zm is not None:
            return zm.ZstdFile(b), None, None
        if not shutil.which("zstd"):
            raise ImageError("Layer %s ist zstd-komprimiert: Python >= 3.14 oder das Werkzeug zstd noetig "
                             "(oder umkomprimieren: skopeo copy --dest-compress-format gzip)", what)
        fd, tmp = tempfile.mkstemp(dir=tmpdir)
        tmpfiles.append(tmp)
        with os.fdopen(fd, "wb") as out:
            while True:
                chunk = b.read(CHUNK)
                if not chunk:
                    break
                out.write(chunk)
        fin = open(tmp, "rb")
        p = subprocess.Popen(["zstd", "-d", "-c", "-q"], stdin=fin, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL)
        fin.close()
        return p.stdout, None, p
    return b, None, None


def _layer_stream(src, name, digest, unp, tmpfiles):
    """Decompressed stream of a layer blob plus the raw reader (for its digest)."""
    f = src.open(name)
    raw = _Reader(f, digest.split(":", 1)[0] if digest else "sha256")
    kind, b = _magic_stream(raw)
    stream, _, proc = _decompress(kind, b, digest or name, unp.tmpdir, tmpfiles)
    return stream, raw, proc


def unpack(path, staging, ref=None, platform=None, max_bytes=DEFAULT_MAX_BYTES, max_entries=MAX_ENTRIES,
           tmpdir=None):
    """Unpack the selected image of ``path`` into ``staging`` (an empty private directory).

    Returns ``(info, meta, notes)``: info = {ref, digest, platform, architecture, source, format, layers},
    meta = host path -> (mode, uid, gid, mtime) for RootFS, notes = German notes for the report."""
    try:
        return _unpack(path, staging, ref, platform, max_bytes, max_entries, tmpdir)
    except (AttributeError, TypeError, KeyError, ValueError, IndexError, RecursionError, OverflowError) as ex:
        # a JSON document or header of an unexpected shape: refuse the input instead of a traceback
        raise ImageError("Image-Archiv hat ein unerwartetes Format (%s: %s)", type(ex).__name__, str(ex)[:200])


def _plain_tar(path, tmpdir, max_bytes, tmpfiles):
    """A compressed outer archive (docker save | gzip) is decompressed once into a private file: tarfile would
    otherwise decompress it again from the start for every member it seeks back to."""
    with open(path, "rb") as f:
        kind, b = _magic_stream(f)
        if kind == "tar":
            return path
        stream, _raw, proc = _decompress(kind, b, path, tmpdir, tmpfiles)
        fd, tmp = tempfile.mkstemp(dir=tmpdir, suffix=".tar")
        tmpfiles.append(tmp)
        r = _Reader(stream, cap=max_bytes + STREAM_SLACK, what=os.path.basename(path))
        try:
            with os.fdopen(fd, "wb") as out:
                while True:
                    chunk = r.read(CHUNK)
                    if not chunk:
                        break
                    out.write(chunk)
        except (EOFError, lzma.LZMAError, zlib_error(), OSError) as ex:
            raise ImageError("Image-Archiv beschaedigt: %s (%s)", os.path.basename(path), ex)
        finally:
            if proc is not None:
                proc.stdout.close()
                proc.wait()
        return tmp


def _unpack(path, staging, ref, platform, max_bytes, max_entries, tmpdir):
    path = os.path.abspath(path)
    tmpfiles = []
    if os.path.isdir(path):
        src = _DirSource(path)
    elif os.path.isfile(path):
        try:
            src = _TarSource(_plain_tar(path, tmpdir or staging, max_bytes, tmpfiles), os.path.basename(path))
        except BaseException:
            _unlink_all(tmpfiles)
            raise
    else:
        raise ImageError("--image %s ist weder Datei noch Verzeichnis", path)
    try:
        if src.exists("index.json") and src.exists("oci-layout"):
            fmt, cands = "oci", _oci_candidates(src)
        elif src.exists("manifest.json"):
            fmt, cands = "docker-archive", _docker_candidates(src)
        else:
            raise ImageError("%s ist weder OCI-Layout (oci-layout, index.json) noch Docker-Archiv (manifest.json)",
                             path)
        c = select(cands, ref, platform, src)
        if c.cfg is None:
            _load_config(src, c)
        if len(c.layers) > MAX_LAYERS:
            raise ImageError("Image hat mehr als %d Layer", MAX_LAYERS)
        if c.diff_ids is not None and len(c.diff_ids) != len(c.layers):
            raise ImageError("Image-Konfiguration passt nicht zum Manifest: %d diff_ids, %d Layer",
                             len(c.diff_ids), len(c.layers))
        unp = Unpacker(staging, max_bytes=max_bytes, max_entries=max_entries, tmpdir=tmpdir or staging)
        unp.budget = _Budget(max_bytes + STREAM_SLACK)       # decompressed bytes of all layers together
        for i, (name, digest, _mt) in enumerate(c.layers):
            what = digest or name
            if not src.exists(name):
                raise ImageError("Layer-Blob fehlt im Archiv: %s", what)
            stream, raw, proc = _layer_stream(src, name, digest, unp, tmpfiles)
            diff = _Reader(stream, c.diff_ids[i].split(":", 1)[0] if c.diff_ids else "sha256", what=what,
                           budget=unp.budget)
            try:
                unp.apply(io.BufferedReader(diff, CHUNK), what)
                diff.drain()
                raw.drain()
            except (EOFError, lzma.LZMAError, zlib_error(), OSError) as ex:
                raise ImageError("Layer %s beschaedigt oder nicht lesbar (%s)", what, ex)
            finally:
                if proc is not None:
                    proc.stdout.close()
                    proc.wait()
            if proc is not None and proc.returncode != 0:
                raise ImageError("Layer %s beschaedigt oder nicht lesbar (%s)", what, "zstd")
            if digest and raw.digest() != digest:
                raise ImageError("Digest stimmt nicht: %s (erwartet %s, gelesen %s)", name, digest, raw.digest())
            if c.diff_ids and diff.digest() != c.diff_ids[i]:
                raise ImageError("Digest stimmt nicht: %s (erwartet %s, gelesen %s)", "diff_id %d" % (i + 1),
                                 c.diff_ids[i], diff.digest())
        meta = unp.finish()
    finally:
        src.close()
        _unlink_all(tmpfiles)
    cfg = c.cfg or {}
    refname = next((n for n in c.names if n and ":" in n.rsplit("/", 1)[-1] or "@" in n), None) or \
        next((n for n in c.names if n), "")
    info = {"ref": refname, "digest": c.digest or "", "platform": c.platform, "source": os.path.basename(path),
            "format": fmt, "layers": len(c.layers),
            "architecture": ELF_ARCH.get(str(cfg.get("architecture") or ""), str(cfg.get("architecture") or ""))}
    return info, meta, list(unp.notes)


def _unlink_all(paths):
    for t in paths:
        try:
            os.unlink(t)
        except OSError:
            pass


def looks_like_image(path):
    """True if a --root directory is an image layout or archive directory rather than a root filesystem."""
    j = lambda n: os.path.join(path, n)        # noqa: E731
    if os.path.isdir(j("etc")) or os.path.isdir(j("usr")):
        return False
    return (os.path.isfile(j("oci-layout")) and os.path.isfile(j("index.json"))) or os.path.isfile(j("manifest.json"))
