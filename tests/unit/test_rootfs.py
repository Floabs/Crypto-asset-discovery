"""Change 0008: RootFS confines every file access of an image scan to the scanned tree."""
import os
import stat
import threading

import pytest

from pqcinv.rootfs import MAX_LINKS, RootFS


@pytest.fixture
def tree(tmp_path):
    """root/ = the image, outside/ = the scanning host's files an attacker would like to read."""
    root, outside = tmp_path / "root", tmp_path / "outside"
    (root / "etc" / "ssl" / "certs").mkdir(parents=True)
    (root / "usr" / "share" / "ca-certificates").mkdir(parents=True)
    (root / "usr" / "lib").mkdir(parents=True)
    outside.mkdir()
    (outside / "secret").write_text("HOST-SECRET")
    (root / "usr" / "share" / "ca-certificates" / "ca.crt").write_text("IMAGE-CA")
    return root, outside


def test_host_mode_is_pass_through(tmp_path):
    fs = RootFS("/")
    assert fs.live and fs.root == "/"
    p = str(tmp_path / "x")
    open(p, "w").write("1")
    assert fs.resolve(p) == p and fs.host(p) == p and fs.guest(p) == p
    assert fs.read_text(p) == "1" and fs.isfile(p) and fs.realpath(p) == os.path.realpath(p)


def test_root_given_as_symlink_to_slash_is_host(tmp_path):
    link = tmp_path / "slash"
    link.symlink_to("/")
    assert RootFS(str(link)).live


def test_absolute_symlink_is_rerooted(tree):
    root, outside = tree
    # absolute link to a host file that does not exist in the image
    (root / "etc" / "leak").symlink_to(str(outside / "secret"))
    # absolute link to a file that exists in the image
    (root / "etc" / "ssl" / "certs" / "ca.pem").symlink_to("/usr/share/ca-certificates/ca.crt")
    fs = RootFS(str(root))
    assert fs.read_text("/etc/leak") is None
    assert not fs.exists("/etc/leak") and fs.host("/etc/leak") is None
    assert fs.read_text("/etc/ssl/certs/ca.pem") == "IMAGE-CA"
    assert fs.realpath("/etc/ssl/certs/ca.pem") == "/usr/share/ca-certificates/ca.crt"
    assert fs.host("/etc/ssl/certs/ca.pem") == str(root / "usr/share/ca-certificates/ca.crt")


def test_dotdot_and_relative_links_are_clamped(tree):
    root, outside = tree
    depth = "../" * 20
    (root / "etc" / "up").symlink_to(depth + "outside/secret")
    (root / "etc" / "updir").symlink_to(depth)
    fs = RootFS(str(root))
    assert fs.read_text("/etc/up") is None
    assert fs.read_text("/../../outside/secret") is None
    assert fs.read_text("/etc/updir/outside/secret") is None
    # the clamped directory is the image root itself, not the host /
    assert fs.resolve("/etc/updir") == str(root)
    assert sorted(fs.listdir("/etc/updir")) == ["etc", "usr"]
    assert fs.read_text("/etc/updir/usr/share/ca-certificates/ca.crt") == "IMAGE-CA"


def test_symlinked_directory_to_host(tree):
    root, outside = tree
    (root / "srv").symlink_to(str(outside))                     # absolute: re-rooted, does not exist
    (root / "opt").symlink_to("../" * 10 + str(outside)[1:])    # relative escape: clamped, does not exist
    fs = RootFS(str(root))
    for d in ("/srv", "/opt"):
        assert fs.read_text(d + "/secret") is None
        assert list(fs.walk(d)) == []
        with pytest.raises(OSError):
            fs.listdir(d)
        assert fs.glob(d + "/*") == []


def test_missing_component_then_dotdot_still_resolves_links(tree):
    root, outside = tree
    (root / "etc" / "linkdir").symlink_to(str(outside))
    fs = RootFS(str(root))
    # '/nope/../etc/linkdir/secret' must not become root/etc/linkdir/secret followed by the kernel
    assert fs.read_text("/nope/../etc/linkdir/secret") is None
    assert fs.read_text("/nope/../usr/share/ca-certificates/ca.crt") == "IMAGE-CA"


def test_symlink_loops_terminate(tree):
    root, _ = tree
    (root / "etc" / "a").symlink_to("b")
    (root / "etc" / "b").symlink_to("a")
    (root / "etc" / "self").symlink_to("/etc/self")
    fs = RootFS(str(root))
    for p in ("/etc/a", "/etc/self", "/etc/self/x"):
        assert fs.resolve(p) is None
        assert fs.read_text(p) is None and not fs.exists(p) and not fs.isfile(p)
    with pytest.raises(OSError):
        fs.open("/etc/a")


def test_link_chain_limit(tree):
    root, _ = tree
    (root / "etc" / "l0").write_text("end")
    for i in range(1, MAX_LINKS + 2):
        (root / "etc" / ("l%d" % i)).symlink_to("l%d" % (i - 1))
    fs = RootFS(str(root))
    assert fs.read_text("/etc/l%d" % MAX_LINKS) == "end"
    assert fs.read_text("/etc/l%d" % (MAX_LINKS + 1)) is None


def test_fifo_is_never_opened(tree):
    root, _ = tree
    os.mkfifo(str(root / "etc" / "fifo"))
    (root / "etc" / "to-fifo").symlink_to("/etc/fifo")
    fs = RootFS(str(root))
    result = {}
    t = threading.Thread(target=lambda: result.update(a=fs.read_text("/etc/fifo"), b=fs.read_text("/etc/to-fifo")))
    t.daemon = True
    t.start()
    t.join(5)
    assert not t.is_alive(), "reading a FIFO blocked"
    assert result == {"a": None, "b": None}
    assert fs.host("/etc/fifo") is None and not fs.isfile("/etc/fifo")


def test_device_node_is_never_opened(tree, monkeypatch):
    """Device nodes in an image are the host's devices; mknod needs root, so fake the lstat result."""
    root, _ = tree
    (root / "dev").mkdir()
    (root / "dev" / "sda").write_text("pretend-disk")
    real_lstat = os.lstat

    def fake_lstat(p, *a, **kw):
        st = real_lstat(p, *a, **kw)
        if str(p).endswith("/dev/sda"):
            return os.stat_result((stat.S_IFBLK | 0o660,) + tuple(st)[1:])
        return st
    monkeypatch.setattr(os, "lstat", fake_lstat)
    opened = []
    real_open = os.open
    monkeypatch.setattr(os, "open", lambda p, *a, **kw: opened.append(p) or real_open(p, *a, **kw))
    fs = RootFS(str(root))
    assert fs.read_text("/dev/sda") is None and fs.host("/dev/sda") is None
    assert not any(str(p).endswith("sda") for p in opened)


def test_open_is_read_only(tree):
    fs = RootFS(str(tree[0]))
    for mode in ("w", "a", "r+", "x"):
        with pytest.raises(ValueError):
            fs.open("/etc/x", mode)


def test_walk_reports_guest_paths_and_skips_links(tree):
    root, outside = tree
    (root / "usr" / "lib" / "libfoo.so.1").write_text("x")
    (root / "lib").symlink_to("usr/lib")
    (root / "usr" / "lib" / "host").symlink_to(str(outside))
    fs = RootFS(str(root))
    files = [os.path.join(dp, f) for dp, _, fns in fs.walk("/lib") for f in fns]
    # the link to the host dir does not exist inside the image: a (dangling) file entry, never a directory
    assert sorted(files) == ["/lib/host", "/lib/libfoo.so.1"] and not fs.exists("/lib/host")
    seen = [dp for dp, _, _ in fs.walk("/")]
    assert all(not d.startswith(str(root)) for d in seen) and "/usr/lib/host" not in seen


def test_walk_prunes_excluded_dirs(tree):
    root, _ = tree
    out = root / "srv" / "scan-out"
    out.mkdir(parents=True)
    (out / "cbom.json").write_text("{}")
    fs = RootFS(str(root), exclude=[str(out)])
    assert not any(dp.startswith("/srv/scan-out") for dp, _, _ in fs.walk("/"))


def test_glob_in_root(tree):
    root, outside = tree
    (root / "etc" / "ssh" / "sshd_config.d").mkdir(parents=True)
    (root / "etc" / "ssh" / "sshd_config.d" / "a.conf").write_text("a")
    (root / "etc" / "ssh" / "sshd_config.d" / "b.conf").symlink_to(str(outside / "secret"))
    (root / "etc" / "conf.d").symlink_to("/etc/ssh/sshd_config.d")
    fs = RootFS(str(root))
    assert fs.glob("/etc/ssh/sshd_config.d/*.conf") == ["/etc/ssh/sshd_config.d/a.conf"]
    assert fs.glob("/etc/conf.d/*.conf") == ["/etc/conf.d/a.conf"]
    # like glob.glob: a symlinked directory matches one level (resolved inside the root), never the host's dir
    assert fs.glob("/etc/**/*.conf", recursive=True) == ["/etc/conf.d/a.conf", "/etc/ssh/sshd_config.d/a.conf"]


def test_walk_classifies_symlinks_inside_the_root(tree):
    """os.walk would follow an absolute symlink on the host to decide dir vs file."""
    root, outside = tree
    (root / "etc" / "hostdir").symlink_to("/usr")             # host /usr exists, image /usr exists too
    (root / "etc" / "nodir").symlink_to(str(outside))        # exists on the host, not in the image
    fs = RootFS(str(root))
    dp, dns, fns = next(fs.walk("/etc"))
    assert "hostdir" in dns and "nodir" in fns and "nodir" not in dns


def test_owner_names_from_image(tree):
    root, _ = tree
    (root / "etc" / "passwd").write_text("root:x:0:0::/root:/bin/sh\npostgres:x:70:70::/var/lib/postgresql:/bin/sh\n")
    (root / "etc" / "group").write_text("root:x:0:\npostgres:x:70:\n")
    fs = RootFS(str(root))
    assert fs.owner_names(70, 70) == ("postgres", "postgres")
    assert fs.owner_names(4242, 4243) == ("4242", "4243")


def test_owner_names_never_read_host_passwd(tree):
    root, _ = tree
    (root / "etc" / "passwd").symlink_to("/etc/passwd")      # re-rooted: the image has no passwd
    fs = RootFS(str(root))
    assert fs.owner_names(0, 0) == ("0", "0")
