import os

from pqcinv.pkgdb import PackageDB, detect_backend, family_of


def _w(root, rel, text):
    p = os.path.join(str(root), rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(text)


def test_family_detection():
    assert family_of({"ID": "parrot", "ID_LIKE": "debian"}) == "debian"
    assert family_of({"ID": "kali"}) == "debian"
    assert family_of({"ID": "rocky", "ID_LIKE": "rhel centos fedora"}) == "rhel"
    assert family_of({"ID": "opensuse-leap", "ID_LIKE": "suse opensuse"}) == "suse"
    assert family_of({"ID": "manjaro", "ID_LIKE": "arch"}) == "arch"
    assert family_of({"ID": "alpine"}) == "alpine"
    assert family_of({"ID": "nixos"}) == "unknown"


def test_dpkg_backend(tmp_path):
    _w(tmp_path, "var/lib/dpkg/info/libssl3t64:amd64.list", "/.\n/usr/lib/x86_64-linux-gnu/libssl.so.3\n")
    _w(tmp_path, "var/lib/dpkg/status",
       "Package: libssl3t64\nStatus: install ok installed\nVersion: 3.0.13-0ubuntu3\n\n"
       "Package: gone\nStatus: deinstall ok config-files\nVersion: 1.0\n")
    assert detect_backend(str(tmp_path)) == "dpkg"
    db = PackageDB(root=str(tmp_path))
    assert db.owner("/usr/lib/x86_64-linux-gnu/libssl.so.3") == "libssl3t64"
    assert db.owner("/lib/x86_64-linux-gnu/libssl.so.3") == "libssl3t64"     # usrmerge alias
    assert db.version("libssl3t64") == "3.0.13-0ubuntu3"
    assert db.version("gone") == ""
    assert db.purl("libssl3t64", "ubuntu", "amd64") == "pkg:deb/ubuntu/libssl3t64@3.0.13-0ubuntu3?arch=amd64"


def test_pacman_backend(tmp_path):
    _w(tmp_path, "var/lib/pacman/local/openssl-3.4.0-1/desc", "%NAME%\nopenssl\n\n%VERSION%\n3.4.0-1\n")
    _w(tmp_path, "var/lib/pacman/local/openssl-3.4.0-1/files", "%FILES%\nusr/\nusr/lib/\nusr/lib/libssl.so.3\n\n")
    assert detect_backend(str(tmp_path)) == "pacman"
    db = PackageDB(root=str(tmp_path))
    assert db.owner("/usr/lib/libssl.so.3") == "openssl"
    assert db.version("openssl") == "3.4.0-1"
    assert db.purl("openssl", "arch", "x86_64").startswith("pkg:alpm/arch/openssl@3.4.0-1")


def test_apk_backend(tmp_path):
    _w(tmp_path, "lib/apk/db/installed",
       "C:Q1abc\nP:libssl3\nV:3.3.2-r1\nF:usr/lib\nR:libssl.so.3\nZ:Q1x\n\nP:musl\nV:1.2.5-r0\nF:lib\nR:ld-musl-x86_64.so.1\n")
    assert detect_backend(str(tmp_path)) == "apk"
    db = PackageDB(root=str(tmp_path))
    assert db.owner("/usr/lib/libssl.so.3") == "libssl3"
    assert db.owner("/lib/ld-musl-x86_64.so.1") == "musl"
    assert db.version("libssl3") == "3.3.2-r1"
    assert db.purl("libssl3", "alpine").startswith("pkg:apk/alpine/libssl3@3.3.2-r1")


def test_rpm_backend_uses_single_query(tmp_path):
    calls = []

    def runner(cmd):
        calls.append(cmd)
        if "%{FILENAMES}" in cmd[-1]:
            return "/usr/lib64/libssl.so.3\topenssl-libs\n/usr/bin/openssl\topenssl\n"
        return "openssl-libs\t3.2.2-9.el9\nopenssl\t3.2.2-9.el9\n"
    os.makedirs(os.path.join(str(tmp_path), "var/lib/rpm"))
    db = PackageDB(root=str(tmp_path), runner=runner)
    assert db.backend == "rpm"
    assert db.owner("/usr/lib64/libssl.so.3") == "openssl-libs"
    assert db.version("openssl") == "3.2.2-9.el9"
    assert len(calls) == 2 and all("--dbpath" in c and "--root" not in c for c in calls)
    assert db.purl("openssl-libs", "rocky", "x86_64") == \
        "pkg:rpm/rocky/openssl-libs@3.2.2-9.el9?arch=x86_64&distro=rocky"


def test_no_backend(tmp_path):
    db = PackageDB(root=str(tmp_path))
    assert db.backend is None
    assert db.owner("/usr/bin/x") == "" and db.purl("x", "y") == ""
