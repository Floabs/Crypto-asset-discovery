"""Change 0013: image archives and OCI layouts (--image) - safe unpacking, whiteouts, digests, selection."""
import ast
import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import stat
import subprocess
import sys
import tarfile

import pytest

from conftest import ROOT, need

from pqcinv import ociimage
from pqcinv.ociimage import ImageError, Unpacker, unpack
from pqcinv.rootfs import RootFS


# ------------------------------------------------------------------------------------------ builders
def F(name, data=b"", mode=0o644, uid=0, gid=0, mtime=1700000000):
    return ("f", name, data if isinstance(data, bytes) else data.encode(), mode, uid, gid, mtime)


def D(name, mode=0o755, uid=0, gid=0):
    return ("d", name, None, mode, uid, gid, 1700000000)


def S(name, target):
    return ("s", name, target, 0o777, 0, 0, 1700000000)


def H(name, target):
    return ("h", name, target, 0o644, 0, 0, 1700000000)


def X(name, kind):
    return ("x", name, kind, 0o644, 0, 0, 1700000000)


def layer(entries):
    """Uncompressed layer tar bytes."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for kind, name, data, mode, uid, gid, mtime in entries:
            ti = tarfile.TarInfo(name)
            ti.mode, ti.uid, ti.gid, ti.mtime = mode, uid, gid, mtime
            if kind == "f":
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
                continue
            ti.type = {"d": tarfile.DIRTYPE, "s": tarfile.SYMTYPE, "h": tarfile.LNKTYPE}.get(kind) or data
            if kind in ("s", "h"):
                ti.linkname = data
            tf.addfile(ti)
    return buf.getvalue()


def sha(b):
    return "sha256:" + hashlib.sha256(b).hexdigest()


def compress(b, how):
    if how == "gzip":
        return gzip.compress(b, mtime=0)
    if how == "bzip2":
        return bz2.compress(b)
    if how == "xz":
        return lzma.compress(b)
    if how == "zstd":
        return subprocess.run(["zstd", "-q", "-c"], input=b, capture_output=True, check=True).stdout
    return b


def config(diffs, arch="amd64", os_="linux", variant=None):
    c = {"architecture": arch, "os": os_, "rootfs": {"type": "layers", "diff_ids": diffs}, "config": {}}
    if variant:
        c["variant"] = variant
    return json.dumps(c, sort_keys=True).encode()


def write_blob(d, b):
    p = os.path.join(str(d), "blobs", "sha256")
    os.makedirs(p, exist_ok=True)
    with open(os.path.join(p, sha(b)[7:]), "wb") as f:
        f.write(b)
    return sha(b)


def oci_image(d, layers, how="gzip", name="app:1.4", arch="amd64", variant=None):
    """Write one image into an OCI layout dir d; returns the manifest descriptor."""
    raw = [layer(e) for e in layers]
    cfg = config([sha(r) for r in raw], arch=arch, variant=variant)
    cd = write_blob(d, cfg)
    lds = []
    for r in raw:
        c = compress(r, how)
        lds.append({"mediaType": "application/vnd.oci.image.layer.v1.tar" + ("+gzip" if how == "gzip" else ""),
                    "digest": write_blob(d, c), "size": len(c)})
    man = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                      "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cd,
                                 "size": len(cfg)}, "layers": lds}).encode()
    desc = {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": write_blob(d, man), "size": len(man),
            "platform": dict({"architecture": arch, "os": "linux"}, **({"variant": variant} if variant else {}))}
    if name:
        desc["annotations"] = {"io.containerd.image.name": "docker.io/library/" + name,
                               "org.opencontainers.image.ref.name": name.split(":")[-1]}
    return desc


def oci_layout(d, descs):
    os.makedirs(str(d), exist_ok=True)
    with open(os.path.join(str(d), "oci-layout"), "w") as f:
        json.dump({"imageLayoutVersion": "1.0.0"}, f)
    with open(os.path.join(str(d), "index.json"), "w") as f:
        json.dump({"schemaVersion": 2, "manifests": descs}, f)
    return str(d)


def tar_dir(d, out, mode="w"):
    with tarfile.open(str(out), mode) as tf:
        for n in sorted(os.listdir(str(d))):
            tf.add(os.path.join(str(d), n), arcname=n)
    return str(out)


def docker_archive(out, images):
    """Legacy docker save tar: images = [(tags, layers)]; layer dirs <hex>/layer.tar, config <hex>.json."""
    files, manifest = {}, []
    for tags, layers in images:
        raw = [layer(e) for e in layers]
        cfg = config([sha(r) for r in raw])
        files[sha(cfg)[7:] + ".json"] = cfg
        lnames = []
        for r in raw:
            n = sha(r)[7:] + "/layer.tar"
            files[n] = r
            lnames.append(n)
        manifest.append({"Config": sha(cfg)[7:] + ".json", "RepoTags": tags, "Layers": lnames})
    files["manifest.json"] = json.dumps(manifest).encode()
    with tarfile.open(str(out), "w") as tf:
        for n, b in sorted(files.items()):
            ti = tarfile.TarInfo(n)
            ti.size = len(b)
            tf.addfile(ti, io.BytesIO(b))
    return str(out)


def apply(tmp_path, *layers, **kw):
    root = tmp_path / "root"
    root.mkdir(parents=True, exist_ok=True)
    u = Unpacker(str(root), **kw)
    for e in layers:
        u.apply(io.BytesIO(layer(e)), "test")
    u.finish()
    return u, str(root)


def tree(root):
    out = {}
    for dp, dns, fns in os.walk(root):
        for n in dns + fns:
            p = os.path.join(dp, n)
            rel = os.path.relpath(p, root)
            if os.path.islink(p):
                out[rel] = "-> " + os.readlink(p)
            elif os.path.isdir(p):
                out[rel] = "dir"
            else:
                out[rel] = open(p, "rb").read()
    return out


@pytest.fixture
def host(tmp_path):
    """Host-side directory with bait files that a hostile image tries to reach or overwrite."""
    h = tmp_path / "hostside"
    h.mkdir()
    (h / "secret").write_text("HOST-SECRET-42\n")
    return h


def host_snapshot(h):
    return {p: open(os.path.join(dp, p), "rb").read() for dp, _, fns in os.walk(str(h)) for p in fns}


# ------------------------------------------------------------------------------------------ applier
def test_layers_in_order_replace_and_metadata(tmp_path):
    u, root = apply(tmp_path,
                    [D("etc"), F("etc/a", "one"), F("etc/b", "keep"), D("opt"), F("opt/x", "dir-to-be-file")],
                    [F("etc/a", "two", mode=0o600, uid=70, gid=71), D("opt/x"), F("opt/x/y", "inside")])
    t = tree(root)
    assert t["etc/a"] == b"two" and t["etc/b"] == b"keep" and t["opt/x"] == "dir" and t["opt/x/y"] == b"inside"
    fs = RootFS(root, meta=u.meta)
    st = fs.lstat("/etc/a")
    assert (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, int(st.st_mtime)) == (0o600, 70, 71, 1700000000)
    assert stat.S_ISREG(st.st_mode)


def test_whiteouts_hide_lower_layers_in_any_order(tmp_path):
    lower = [F("etc/ssl/private/old.pem", "OLD"), F("etc/ssl/private/keep.pem", "K"), F("opt/legacy/key.pem", "L"),
             F("opt/legacy/sub/deep.pem", "DEEP"), F("opt/other", "O")]
    # whiteout markers first and last in the upper layer: same result
    for upper in ([F("etc/ssl/private/.wh.old.pem"), F("opt/legacy/.wh..wh..opq"), F("opt/legacy/new.pem", "N"),
                   F("opt/legacy/sub/fresh.pem", "F")],
                  [F("opt/legacy/new.pem", "N"), F("opt/legacy/sub/fresh.pem", "F"), F("opt/legacy/.wh..wh..opq"),
                   F("etc/ssl/private/.wh.old.pem")]):
        base = tmp_path / ("o%d" % len(os.listdir(str(tmp_path))))
        base.mkdir()
        _, root = apply(base, lower, upper)
        t = tree(root)
        assert "etc/ssl/private/old.pem" not in t and t["etc/ssl/private/keep.pem"] == b"K"
        assert "opt/legacy/key.pem" not in t and "opt/legacy/sub/deep.pem" not in t
        assert t["opt/legacy/new.pem"] == b"N" and t["opt/legacy/sub/fresh.pem"] == b"F" and t["opt/other"] == b"O"
        assert not any(".wh." in k for k in t)


def test_whiteout_of_a_directory_and_same_layer_entry_kept(tmp_path):
    _, root = apply(tmp_path, [F("srv/app/a", "1"), F("srv/app/b/c", "2"), F("srv/x", "3")],
                    [F("srv/.wh.app"), F("srv/x", "new"), F("srv/.wh.x")])
    t = tree(root)
    assert "srv/app" not in t and t["srv/x"] == b"new"


def test_traversal_names_are_clamped_inside_the_root(tmp_path):
    _, root = apply(tmp_path, [F("../../escape.txt", "E1"), F("/../../etc/escape.txt", "E2"),
                               F("./a/../../../b.txt", "E3"), F("//abs.txt", "E4")])
    t = tree(root)
    assert t["escape.txt"] == b"E1" and t["etc/escape.txt"] == b"E2" and t["b.txt"] == b"E3" and t["abs.txt"] == b"E4"
    assert sorted(os.listdir(str(tmp_path))) == ["root"]


def test_writes_through_symlinked_parents_stay_inside(tmp_path, host):
    before = host_snapshot(host)
    _, root = apply(tmp_path,
                    [S("etc/cron.d", str(host)), S("var/rel", "../../../../../../" + str(host)[1:]), S("lnk", "/")],
                    [F("etc/cron.d/evil", "EVIL"), F("var/rel/secret", "OVERWRITE"), F("lnk/etc/passwd", "P"),
                     H("srv/h", "etc/cron.d/evil")])
    assert host_snapshot(host) == before and sorted(os.listdir(str(host))) == ["secret"]
    t = tree(root)
    # the symlink parent is followed inside the tree, like a runtime applier
    assert t[os.path.join(str(host)[1:], "evil")] == b"EVIL"
    assert t[os.path.join(str(host)[1:], "secret")] == b"OVERWRITE"
    assert t["etc/passwd"] == b"P" and t["srv/h"] == b"EVIL"


def test_final_symlink_component_is_replaced_not_followed(tmp_path, host):
    before = host_snapshot(host)
    _, root = apply(tmp_path, [S("etc/shadow", str(host / "secret")), S("etc/d", str(host))],
                    [F("etc/shadow", "image-shadow"), D("etc/d")])
    assert host_snapshot(host) == before
    t = tree(root)
    assert t["etc/shadow"] == b"image-shadow" and t["etc/d"] == "dir"


def test_hardlinks_only_to_files_inside_the_tree(tmp_path, host):
    before = host_snapshot(host)
    u, root = apply(tmp_path, [F("etc/real", "R", mode=0o640, uid=5), S("hostdir", str(host))],
                    [H("srv/shadow", "/etc/shadow"), H("srv/up", "../../../../etc/passwd"),
                     H("srv/viahost", "hostdir/secret"), H("srv/abs", str(host / "secret")), H("srv/ok", "etc/real"),
                     H("srv/dirlink", "etc")])
    assert host_snapshot(host) == before
    t = tree(root)
    for n in ("srv/shadow", "srv/up", "srv/viahost", "srv/abs", "srv/dirlink"):
        assert n not in t, n
    assert t["srv/ok"] == b"R"
    assert u.meta[os.path.join(root, "srv/ok")][:2] == (0o640, 5)
    assert any("Hardlinks ohne Ziel" in n and n.startswith("Image entpacken: 5 ") for n in u.notes), u.notes


def test_devices_fifos_never_created(tmp_path):
    u, root = apply(tmp_path, [X("dev/sda", tarfile.BLKTYPE), X("srv/mem", tarfile.CHRTYPE),
                               X("etc/ssh/sshd_config", tarfile.FIFOTYPE), F("etc/ok", "ok")])
    for dp, dns, fns in os.walk(root):
        for n in fns:
            assert stat.S_ISREG(os.lstat(os.path.join(dp, n)).st_mode)
    assert "etc/ssh/sshd_config" not in tree(root)
    assert any("3 Geraetedateien" in n for n in u.notes)


def test_no_setid_on_disk_but_reported_from_meta_and_unreadable_modes_readable(tmp_path):
    u, root = apply(tmp_path, [F("usr/bin/su", "x", mode=0o4755), F("etc/shadow", "s", mode=0o000), D("root", 0o700)])
    for rel, disk in (("usr/bin/su", 0o700), ("etc/shadow", 0o600)):
        assert stat.S_IMODE(os.lstat(os.path.join(root, rel)).st_mode) == disk
    fs = RootFS(root, meta=u.meta)
    assert stat.S_IMODE(fs.stat("/usr/bin/su").st_mode) == 0o4755
    assert stat.S_IMODE(fs.stat("/etc/shadow").st_mode) == 0
    assert fs.read_text("/etc/shadow") == "s"


def test_entry_below_a_file_is_skipped(tmp_path):
    u, root = apply(tmp_path, [F("etc/hosts", "h")], [F("etc/hosts/inner", "x")])
    assert tree(root)["etc/hosts"] == b"h" and any("unter einer Datei" in n for n in u.notes)


def test_size_and_entry_caps(tmp_path):
    with pytest.raises(ImageError) as e:
        apply(tmp_path, [F("big", b"x" * 5000)], max_bytes=4096)
    assert "--image-max-gb" in e.value.msgid
    with pytest.raises(ImageError) as e:
        apply(tmp_path / "n", [F("f%d" % i, "x") for i in range(20)], max_entries=10)
    assert "Inode" in e.value.msgid


def test_symlink_loop_parent_is_skipped(tmp_path):
    u, root = apply(tmp_path, [S("a", "/b"), S("b", "/a")], [F("a/x", "1")])
    assert "a/x" not in tree(root)


# ------------------------------------------------------------------------------------------ formats
BASE = [[D("etc"), F("etc/os-release", "ID=debian\n"), F("etc/passwd", "root:x:0:0::/root:/bin/sh\n"
                                                         "postgres:x:70:70::/var/lib/postgresql:/bin/sh\n"),
         F("etc/ssl/private/old.pem", "OLD")],
        [F("srv/app/key.pem", "KEY", mode=0o644, uid=70, gid=70), F("etc/ssl/private/.wh.old.pem")]]


@pytest.mark.parametrize("how", ["tar", "gzip", "bzip2", "xz", pytest.param("zstd", marks=need("zstd"))])
def test_oci_layout_dir_all_compressions(tmp_path, how):
    lay = oci_layout(tmp_path / "lay", [oci_image(tmp_path / "lay", BASE, how=how)])
    st = tmp_path / "st"
    st.mkdir()
    info, meta, notes = unpack(lay, str(st))
    t = tree(str(st))
    assert t["srv/app/key.pem"] == b"KEY" and "etc/ssl/private/old.pem" not in t
    assert info["format"] == "oci" and info["platform"] == "linux/amd64" and info["layers"] == 2
    assert info["ref"] == "docker.io/library/app:1.4" and info["digest"].startswith("sha256:")
    assert info["architecture"] == "x86_64"


def test_zstd_without_decompressor_is_a_clear_error(tmp_path, monkeypatch):
    lay = tmp_path / "lay"
    os.makedirs(str(lay / "blobs" / "sha256"))
    raw = layer(BASE[0])
    fake = b"\x28\xb5\x2f\xfd" + raw         # magic is all that is looked at before giving up
    cfg = config([sha(raw)])
    man = json.dumps({"schemaVersion": 2, "config": {"digest": write_blob(lay, cfg), "size": len(cfg)},
                      "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+zstd",
                                  "digest": write_blob(lay, fake), "size": len(fake)}]}).encode()
    oci_layout(lay, [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": write_blob(lay, man),
                      "size": len(man)}])
    monkeypatch.setattr(ociimage, "_zstd_module", lambda: None)
    monkeypatch.setattr(ociimage.shutil, "which", lambda n: None)
    with pytest.raises(ImageError) as e:
        unpack(str(lay), str(tmp_path))
    assert "zstd" in e.value.msgid and "skopeo" in e.value.msgid


def test_docker_archive_equals_oci_layout(tmp_path):
    arch = docker_archive(tmp_path / "save.tar", [(["app:1.4"], BASE)])
    lay = oci_layout(tmp_path / "lay", [oci_image(tmp_path / "lay", BASE)])
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir(), b.mkdir()
    ia, ma, _ = unpack(arch, str(a))
    ib, mb, _ = unpack(lay, str(b))
    assert tree(str(a)) == tree(str(b))
    rel = lambda m, r: {os.path.relpath(k, r): v for k, v in m.items()}     # noqa: E731
    assert rel(ma, str(a)) == rel(mb, str(b))
    assert ia["format"] == "docker-archive" and ia["ref"] == "app:1.4" and ia["platform"] == "linux/amd64"


def test_oci_archive_tar_and_gzipped_outer_tar(tmp_path):
    lay = oci_layout(tmp_path / "lay", [oci_image(tmp_path / "lay", BASE)])
    for name, mode in (("oci.tar", "w"), ("oci.tar.gz", "w:gz")):
        st = tmp_path / ("st-" + name)
        st.mkdir()
        unpack(tar_dir(lay, tmp_path / name, mode), str(st))
        assert tree(str(st))["srv/app/key.pem"] == b"KEY"


def test_tampered_layer_blob_and_diff_id(tmp_path):
    lay = tmp_path / "lay"
    desc = oci_image(lay, BASE)
    oci_layout(lay, [desc])
    man = json.loads(open(os.path.join(str(lay), "blobs", "sha256", desc["digest"][7:])).read())
    p = os.path.join(str(lay), "blobs", "sha256", man["layers"][1]["digest"][7:])
    data = gzip.decompress(open(p, "rb").read()).replace(b"KEY", b"KEX")
    open(p, "wb").write(gzip.compress(data))
    os.makedirs(str(tmp_path / "x"))
    with pytest.raises(ImageError) as e:
        unpack(str(lay), str(tmp_path / "x"))
    assert "Digest stimmt nicht" in e.value.msgid
    # legacy docker archive: only diff_ids protect the layers
    arch = docker_archive(tmp_path / "d.tar", [(["app:1.4"], BASE)])
    with tarfile.open(arch) as tf:
        members = [(m, tf.extractfile(m).read()) for m in tf.getmembers()]
    with tarfile.open(arch, "w") as tf:
        for m, b in members:
            if m.name.endswith("layer.tar") and b"KEY" in b:
                b = b.replace(b"KEY", b"KEX")
            tf.addfile(m, io.BytesIO(b))
    os.makedirs(str(tmp_path / "y"))
    with pytest.raises(ImageError) as e:
        unpack(arch, str(tmp_path / "y"))
    assert e.value.args_[0] == "diff_id 2"


def test_blob_symlink_to_host_file_is_never_read(tmp_path, host):
    lay = tmp_path / "lay"
    desc = oci_image(lay, BASE)
    oci_layout(lay, [desc])
    man = json.loads(open(os.path.join(str(lay), "blobs", "sha256", desc["digest"][7:])).read())
    p = os.path.join(str(lay), "blobs", "sha256", man["layers"][0]["digest"][7:])
    os.unlink(p)
    os.symlink(str(host / "secret"), p)
    os.makedirs(str(tmp_path / "x"))
    with pytest.raises(ImageError) as e:
        unpack(str(lay), str(tmp_path / "x"))
    assert "fehlt" in e.value.msgid


def test_invalid_digest_never_becomes_a_path(tmp_path):
    lay = tmp_path / "lay"
    oci_layout(lay, [{"mediaType": "application/vnd.oci.image.manifest.v1+json",
                      "digest": "sha256:../../../../etc/passwd", "size": 1}])
    with pytest.raises(ImageError) as e:
        unpack(str(lay), str(tmp_path))
    assert "Ungueltiger Digest" in e.value.msgid


def test_selection_by_ref_digest_and_platform(tmp_path):
    arch = docker_archive(tmp_path / "two.tar", [(["app:1.4"], BASE), (["db:16"], [[F("etc/db", "DB")]])])
    with pytest.raises(ImageError) as e:
        unpack(arch, str(tmp_path))
    assert "mehrere" in e.value.msgid and "app:1.4" in e.value.args_[0] and "db:16" in e.value.args_[0]
    for ref in ("db:16", "docker.io/library/db:16", "db:16"):
        st = tmp_path / ("s" + str(len(os.listdir(str(tmp_path)))))
        st.mkdir()
        info, _, _ = unpack(arch, str(st), ref=ref)
        assert tree(str(st)) == {"etc": "dir", "etc/db": b"DB"} and info["ref"] == "db:16"
    with pytest.raises(ImageError) as e:
        unpack(arch, str(tmp_path), ref="nope:1")
    assert "Kein Image passt" in e.value.msgid
    # multi-platform OCI index: nested index, platform selection, digest prefix
    lay = tmp_path / "multi"
    a = oci_image(lay, [[F("arch", "amd64")]], name=None)
    b = oci_image(lay, [[F("arch", "arm64")]], name=None, arch="arm64", variant="v8")
    idx = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                      "manifests": [a, b, {"mediaType": "application/vnd.oci.image.manifest.v1+json",
                                           "digest": "sha256:" + "0" * 64, "size": 1,
                                           "platform": {"architecture": "s390x", "os": "linux"}}]}).encode()
    oci_layout(lay, [{"mediaType": "application/vnd.oci.image.index.v1+json", "digest": write_blob(lay, idx),
                      "size": len(idx), "annotations": {"org.opencontainers.image.ref.name": "multi:1"}}])
    with pytest.raises(ImageError):
        unpack(str(lay), str(tmp_path))
    for plat, want in (("linux/arm64", b"arm64"), ("linux/aarch64/v8", b"arm64"), ("amd64", b"amd64")):
        st = tmp_path / ("p" + plat.replace("/", "_"))
        st.mkdir()
        info, _, _ = unpack(str(lay), str(st), platform=plat)
        assert tree(str(st))["arch"] == want and info["ref"] == "multi:1"
    st = tmp_path / "bydigest"
    st.mkdir()
    info, _, _ = unpack(str(lay), str(st), ref=b["digest"][:20])
    assert info["platform"] == "linux/arm64/v8"


def test_looks_like_image(tmp_path):
    lay = oci_layout(tmp_path / "lay", [oci_image(tmp_path / "lay", BASE)])
    assert ociimage.looks_like_image(lay)
    (tmp_path / "rootfs" / "etc").mkdir(parents=True)
    assert not ociimage.looks_like_image(str(tmp_path / "rootfs"))


def test_every_image_error_has_an_english_entry():
    from pqcinv.i18n import EN
    tree_ = ast.parse(open(os.path.join(ROOT, "pqcinv", "ociimage.py"), encoding="utf-8").read())
    ids = {n.args[0].value for n in ast.walk(tree_) if isinstance(n, ast.Call) and
           getattr(n.func, "id", "") == "ImageError" and isinstance(n.args[0], ast.Constant)}
    assert len(ids) > 20
    assert not [i for i in ids if i not in EN]
    why = [v.value for n in ast.walk(tree_) if isinstance(n, ast.Dict) for v in n.values
           if isinstance(v, ast.Constant) and isinstance(v.value, str) and " " in v.value]
    assert why and not [w for w in why if w not in EN]


# ------------------------------------------------------------------------------------------ CLI end to end
def pem(*args):
    return subprocess.run(["openssl"] + list(args), check=True, capture_output=True, text=True).stdout


@pytest.fixture(scope="module")
def scanned(tmp_path_factory):
    base = tmp_path_factory.mktemp("ociscan")
    key = pem("genrsa", "2048")
    layers = [
        [D("etc"), F("etc/os-release", 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n'),
         F("etc/passwd", "root:x:0:0::/root:/bin/sh\npostgres:x:70:70::/var/lib/postgresql:/bin/sh\n"),
         F("etc/group", "root:x:0:\npostgres:x:70:\n"),
         F("var/lib/dpkg/status", "Package: libssl3\nStatus: install ok installed\nVersion: 3.0.15-1~deb12u1\n\n"),
         F("var/lib/dpkg/info/libssl3:amd64.list", "/usr/lib/x86_64-linux-gnu/libcrypto.so.3\n"),
         F("usr/lib/x86_64-linux-gnu/libcrypto.so.3", "not really ELF"),
         F("opt/legacy/old-key.pem", pem("genrsa", "1024"), mode=0o644), F("usr/sbin/sshd", "#!/bin/sh\nexit 0\n",
                                                                            mode=0o755)],
        [F("srv/app/key.pem", key, mode=0o644, uid=70, gid=70), F("opt/legacy/.wh..wh..opq"),
         X("dev/null", tarfile.CHRTYPE)],
    ]
    arch = docker_archive(base / "app.tar", [(["registry.example/app:1.4"], layers)])
    tmpd = base / "tmpdir"
    tmpd.mkdir()
    out = base / "out"
    env = dict(os.environ, TMPDIR=str(tmpd))
    r = subprocess.run([sys.executable, "-m", "pqcinv", "--image", arch, "-o", str(out)], cwd=ROOT,
                       capture_output=True, text=True, timeout=900, env=env)
    return {"run": r, "out": out, "tmpd": tmpd, "arch": arch, "base": base}


@need("openssl")
def test_cli_image_scan_finds_p1_key_with_image_owner(scanned):
    r = scanned["run"]
    assert r.returncode == 2, r.stdout[-3000:] + r.stderr[-3000:]
    report = (scanned["out"] / "report.md").read_text()
    assert "/srv/app/key.pem" in report and "postgres -rw-r--r--" in report
    assert "old-key.pem" not in report, "opaque whiteout must hide the lower layer"
    assert "fehlgeschlagen" not in report
    assert "Image registry.example/app:1.4 (app.tar)" in report and "(`--image`)" in report
    rows = (scanned["out"] / "findings.csv").read_text()
    assert any("/srv/app/key.pem" in line and line.startswith("P1") for line in rows.splitlines()), rows[:2000]
    assert "Image entpacken: 1 Geraetedateien" in report


@need("openssl")
def test_cli_image_metadata_and_no_temp_path(scanned):
    bom = json.loads((scanned["out"] / "cbom.cdx.json").read_text())
    meta = {p["name"]: p["value"] for p in bom["metadata"]["component"]["properties"]}
    assert meta["pqcinv:scan-target"] == "image" and meta["pqcinv:image-ref"] == "registry.example/app:1.4"
    assert meta["pqcinv:image-digest"].startswith("sha256:") and meta["pqcinv:image-platform"] == "linux/amd64"
    assert meta["os:family"] == "debian" and bom["metadata"]["component"]["name"] == "registry.example/app:1.4"
    assert any(c.get("purl", "").startswith("pkg:deb/debian/libssl3@") for c in bom["components"])
    for p in scanned["out"].rglob("*"):
        if p.is_file():
            t = p.read_text(errors="replace")
            assert "pqcinv-image-" not in t, p        # the unpack directory (tool copies live in the scan's own tmp)
    assert os.listdir(str(scanned["tmpd"])) == [], "temporary unpack directory left behind"


@need("openssl")
def test_cli_image_cbom_validates(scanned):
    v = pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion
    err = v.JsonStrictValidator(SchemaVersion.V1_6).validate_str((scanned["out"] / "cbom.cdx.json").read_text())
    assert err is None, str(err)[:2000]


def _cli(*args, env=None):
    return subprocess.run([sys.executable, "-m", "pqcinv"] + list(args), cwd=ROOT, capture_output=True, text=True,
                          timeout=120, env=env)


def test_cli_image_errors_exit_3_without_output(tmp_path):
    tmpd = tmp_path / "tmpd"
    tmpd.mkdir()
    env = dict(os.environ, TMPDIR=str(tmpd))
    two = docker_archive(tmp_path / "two.tar", [(["app:1.4"], BASE), (["db:16"], BASE[:1])])
    r = _cli("--image", two, "-o", str(tmp_path / "o1"), env=env)
    assert r.returncode == 3 and "app:1.4" in r.stderr and "db:16" in r.stderr and "--image-ref" in r.stderr
    assert not (tmp_path / "o1").exists() and os.listdir(str(tmpd)) == []
    r = _cli("--image", two, "--root", str(tmp_path), "-o", str(tmp_path / "o2"))
    assert r.returncode == 2 and "--root" in r.stderr
    r = _cli("--platform", "linux/arm64", "-o", str(tmp_path / "o3"))
    assert r.returncode == 2 and "--image" in r.stderr
    (tmp_path / "junk").write_text("not a tar")
    r = _cli("--image", str(tmp_path / "junk"), "-o", str(tmp_path / "o4"), "--lang", "en", env=env)
    assert r.returncode == 3 and "not an image archive" in r.stderr and os.listdir(str(tmpd)) == []
    lay = oci_layout(tmp_path / "lay", [oci_image(tmp_path / "lay", BASE)])
    r = _cli("--root", lay, "-o", str(tmp_path / "o5"))
    assert r.returncode == 2 and "--image" in r.stderr


# ------------------------------------------------------------------------------------------ review-gate regressions
@pytest.mark.parametrize("name", [".wh.", ".wh..", ".wh...", "sub/.wh.", "sub/.wh..", "sub/.wh..."])
def test_malformed_whiteout_names_remove_nothing(tmp_path, name):
    (tmp_path / "SIBLING").write_text("keep")
    u, root = apply(tmp_path, [F("sub/a", "A"), F("top", "T")], [F(name), F("sub/b", "B")])
    assert (tmp_path / "SIBLING").read_text() == "keep"
    t = tree(root)
    assert t["sub/a"] == b"A" and t["top"] == b"T" and t["sub/b"] == b"B"
    assert any("ungueltigem Namen" in n for n in u.notes)


def test_directory_whiteout_after_its_own_children(tmp_path):
    _, root = apply(tmp_path, [F("srv/app/a", "old"), F("srv/app/sub/b", "old")],
                    [F("srv/app/new", "N"), F("srv/.wh.app")])
    t = tree(root)
    assert t["srv/app/new"] == b"N" and "srv/app/a" not in t and "srv/app/sub" not in t


def test_oversized_extended_header_refused_before_reading(tmp_path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        ti = tarfile.TarInfo("x")
        ti.pax_headers = {"comment": "a" * (2 * 1024 * 1024)}
        tf.addfile(ti, io.BytesIO(b""))
    u = Unpacker(str(tmp_path))
    with pytest.raises(ImageError) as e:
        u.apply(io.BufferedReader(io.BytesIO(buf.getvalue())), "big-pax")
    assert "beschaedigt" in e.value.msgid and "extended header" in str(e.value.args_[1])


def test_symlink_amplification_is_bounded(tmp_path):
    long = "/".join(["d", ".."] * 780)
    links = [D("d")] + [S("L%d" % i, "%s/L%d" % (long, i + 1)) for i in range(40)] + [D("L40")]
    with pytest.raises(ImageError) as e:
        apply(tmp_path, links, [F("L0/f%d" % i, "x") for i in range(40)], max_entries=1000)
    assert "aufwendig" in e.value.msgid


def test_many_opaque_markers_stay_linear(tmp_path):
    import time
    n = 3000
    t0 = time.time()
    apply(tmp_path, [F("x", "1")], [D("d%d" % i) for i in range(n)] + [F(".wh..wh..opq") for _ in range(n)] +
          [F("d%d/.wh..wh..opq" % i) for i in range(n)])
    assert time.time() - t0 < 20


def test_too_deep_paths_are_skipped(tmp_path):
    u, root = apply(tmp_path, [F("/".join(["a"] * 300) + "/f", "deep"), F("ok", "1")])
    assert tree(root)["ok"] == b"1" and any("256" in n for n in u.notes)
    assert max(dp.count("/") for dp, _, _ in os.walk(root)) - root.count("/") <= 257


def test_bad_header_values_do_not_crash(tmp_path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        ti = tarfile.TarInfo("etc/f")
        ti.size = 1
        ti.pax_headers = {"mtime": "1e400"}
        tf.addfile(ti, io.BytesIO(b"x"))
    root = tmp_path / "r"
    root.mkdir()
    u = Unpacker(str(root))
    try:
        u.apply(io.BufferedReader(io.BytesIO(buf.getvalue())), "t")
    except ImageError:
        pass                                    # refusing the layer is fine, a traceback is not
    u.finish()


def test_empty_layer_blob_is_an_empty_layer(tmp_path):
    root = tmp_path / "r"
    root.mkdir()
    u = Unpacker(str(root))
    u.apply(io.BufferedReader(io.BytesIO(b"")), "empty")
    assert u.finish() == {str(root): ociimage.DIR_META}


def test_digest_prefix_of_index_and_config_selects(tmp_path):
    lay = tmp_path / "lay"
    a = oci_image(lay, [[F("arch", "amd64")]], name=None)
    idx = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                      "manifests": [a]}).encode()
    idg = write_blob(lay, idx)
    oci_layout(lay, [{"mediaType": "application/vnd.oci.image.index.v1+json", "digest": idg, "size": len(idx)}])
    man = json.loads(open(os.path.join(str(lay), "blobs", "sha256", a["digest"][7:])).read())
    for ref in (idg[:19], man["config"]["digest"][:19], a["digest"][:19]):
        st = tmp_path / ref.replace(":", "_")
        st.mkdir()
        unpack(str(lay), str(st), ref=ref)
        assert tree(str(st))["arch"] == b"amd64"


def test_malformed_documents_are_image_errors(tmp_path):
    lay = tmp_path / "lay"
    desc = oci_image(lay, BASE)
    desc["platform"] = "linux/amd64"
    desc["annotations"] = ["x"]
    oci_layout(lay, [desc])
    st = tmp_path / "st"
    st.mkdir()
    unpack(str(lay), str(st))                    # odd but harmless shapes are ignored
    lay2 = tmp_path / "lay2"
    oci_layout(lay2, [{"mediaType": "application/vnd.oci.image.manifest.v1+json",
                       "digest": write_blob(lay2, json.dumps({"config": {"digest": 5}, "layers": []}).encode())}])
    with pytest.raises(ImageError):
        unpack(str(lay2), str(st))


def test_legacy_archive_without_diff_ids_is_refused(tmp_path):
    raw = layer(BASE[0])
    cfg = json.dumps({"architecture": "amd64", "os": "linux"}).encode()
    files = {sha(cfg)[7:] + ".json": cfg, "l/layer.tar": raw,
             "manifest.json": json.dumps([{"Config": sha(cfg)[7:] + ".json", "RepoTags": ["x:1"],
                                           "Layers": ["l/layer.tar"]}]).encode()}
    p = tmp_path / "a.tar"
    with tarfile.open(str(p), "w") as tf:
        for n, b in files.items():
            ti = tarfile.TarInfo(n)
            ti.size = len(b)
            tf.addfile(ti, io.BytesIO(b))
    with pytest.raises(ImageError) as e:
        unpack(str(p), str(tmp_path))
    assert "diff_ids" in e.value.msgid


def test_outer_symlink_member_loop_is_an_image_error(tmp_path):
    p = tmp_path / "loop.tar"
    man = json.dumps([{"Config": "c.json", "RepoTags": ["x:1"], "Layers": ["l0.tar"]}]).encode()
    with tarfile.open(str(p), "w") as tf:
        ti = tarfile.TarInfo("manifest.json")
        ti.size = len(man)
        tf.addfile(ti, io.BytesIO(man))
        for a, b in (("l0.tar", "l1.tar"), ("l1.tar", "l0.tar"), ("c.json", "l0.tar")):
            ti = tarfile.TarInfo(a)
            ti.type, ti.linkname = tarfile.SYMTYPE, b
            tf.addfile(ti)
    with pytest.raises(ImageError):
        unpack(str(p), str(tmp_path))


def test_sigterm_removes_the_unpack_directory(tmp_path):
    import signal
    import time
    big = [[F("zero", b"\0" * (300 * 1024 * 1024))]]
    lay = oci_layout(tmp_path / "lay", [oci_image(tmp_path / "lay", big)])
    tmpd = tmp_path / "tmpd"
    tmpd.mkdir()
    p = subprocess.Popen([sys.executable, "-m", "pqcinv", "--image", lay, "-o", str(tmp_path / "o")], cwd=ROOT,
                         env=dict(os.environ, TMPDIR=str(tmpd)), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    deadline = time.time() + 30
    while time.time() < deadline and not any(n.startswith("pqcinv-image-") for n in os.listdir(str(tmpd))):
        time.sleep(0.02)
    p.send_signal(signal.SIGTERM)
    p.communicate(timeout=120)
    assert os.listdir(str(tmpd)) == []


def test_decompressed_bytes_are_capped_over_all_layers(tmp_path, monkeypatch):
    # data that is never written (here: payload of skipped device entries) still counts against the budget
    monkeypatch.setattr(ociimage, "STREAM_SLACK", 0)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        ti = tarfile.TarInfo("pad")
        ti.type, ti.size = b"Z", 600 * 1024                 # unknown type: tarfile streams its data, nothing created
        tf.addfile(ti, io.BytesIO(b"\0" * ti.size))
    raw = buf.getvalue()
    lay = tmp_path / "lay"
    blob = gzip.compress(raw, mtime=0)
    cfg = config([sha(raw)] * 3)
    ld = {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": write_blob(lay, blob),
          "size": len(blob)}
    man = json.dumps({"schemaVersion": 2, "config": {"digest": write_blob(lay, cfg), "size": len(cfg)},
                      "layers": [ld] * 3}).encode()
    oci_layout(lay, [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": write_blob(lay, man),
                      "size": len(man)}])
    st = tmp_path / "st"
    st.mkdir()
    with pytest.raises(ImageError) as e:
        unpack(str(lay), str(st), max_bytes=1024 * 1024)
    assert "--image-max-gb" in e.value.msgid
