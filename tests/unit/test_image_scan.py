"""Change 0008: end-to-end scan of an unpacked image (--root) - confined, offline, nothing executed."""
import json
import os
import subprocess
import sys

import pytest

from conftest import ROOT, need


def w(root, rel, text, mode=None):
    p = os.path.join(str(root), rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(text)
    if mode is not None:
        os.chmod(p, mode)
    return p


def ln(root, rel, target):
    p = os.path.join(str(root), rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    os.symlink(target, p)


def pem(*args):
    return subprocess.run(["openssl"] + list(args), check=True, capture_output=True, text=True).stdout


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    """A small Debian-like image plus host-side files that the image's symlinks point at."""
    base = tmp_path_factory.mktemp("img")
    img, host, marker = base / "rootfs", base / "host", base / "markers"
    img.mkdir(), host.mkdir(), marker.mkdir()
    # as root, give the key an owner id the host does not know; otherwise map our own id in the image
    uid, gid = (4242, 4243) if os.geteuid() == 0 else (os.getuid(), os.getgid())

    # host-side bait: a private key and a token the image tries to reach through symlinks
    host_key = pem("genrsa", "2048")
    w(host, "host_ssh_key", host_key)
    w(host, "token.env", "API_TOKEN=ghp_" + "HostOnly42" * 4 + "\n")

    w(img, "etc/os-release", 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n')
    w(img, "etc/hostname", "webapp-image\n")
    w(img, "etc/passwd", "root:x:0:0::/root:/bin/sh\nimgowner:x:%d:%d::/srv:/bin/sh\n" % (uid, gid))
    w(img, "etc/group", "root:x:0:\nimggroup:x:%d:\n" % gid)
    # dpkg database: libssl3 owns libcrypto
    w(img, "var/lib/dpkg/status", "Package: libssl3\nStatus: install ok installed\nVersion: 3.0.15-1~deb12u1\n\n")
    w(img, "var/lib/dpkg/info/libssl3:amd64.list", "/usr/lib/x86_64-linux-gnu/libcrypto.so.3\n")
    w(img, "usr/lib/x86_64-linux-gnu/libcrypto.so.3", "not really ELF")
    # world-readable private key (P1) and a certificate reached through an in-image absolute symlink
    w(img, "srv/app/key.pem", pem("genrsa", "2048"), mode=0o644)
    if os.geteuid() == 0:
        os.chown(os.path.join(str(img), "srv/app/key.pem"), uid, gid)
    cert = pem("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "/dev/null", "-days", "30",
               "-subj", "/CN=image-ca")
    w(img, "usr/share/ca-certificates/local/image-ca.crt", cert)
    ln(img, "etc/ssl/certs/image-ca.pem", "/usr/share/ca-certificates/local/image-ca.crt")
    # escapes: absolute link to the host key, relative escape, directory link to the host, loop, FIFO
    ln(img, "etc/ssl/private/host.pem", str(host / "host_ssh_key"))
    ln(img, "srv/leak.pem", "../" * 15 + str(host / "host_ssh_key")[1:])
    ln(img, "home/evil", str(host))
    ln(img, "etc/secrets", "../" * 15 + str(host)[1:])
    ln(img, "etc/loop", "/etc/loop")
    os.mkfifo(os.path.join(str(img), "etc/ssl/private/fifo.pem"))
    os.makedirs(os.path.join(str(img), "etc/ssh"), exist_ok=True)
    os.mkfifo(os.path.join(str(img), "etc/ssh/ssh_config"))
    # sshd with Include, nginx with a hybrid group
    w(img, "etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n")
    w(img, "etc/ssh/sshd_config.d/10-kex.conf", "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\n")
    w(img, "etc/nginx/nginx.conf", "http { include /etc/nginx/conf.d/*.conf; }\n")
    w(img, "etc/nginx/conf.d/tls.conf", "server { ssl_certificate /etc/ssl/certs/image-ca.pem;\n"
                                        "  ssl_ecdh_curve X25519MLKEM768:X25519; ssl_protocols TLSv1.3; }\n")
    # executables that must never run
    for b in ("usr/sbin/sshd", "usr/bin/openssl", "sbin/ldconfig", "usr/sbin/postconf", "usr/sbin/nginx",
              "usr/bin/ssh", "usr/bin/gpg", "bin/sh"):
        w(img, b, "#!/bin/sh\ntouch %s/%s\n" % (marker, b.replace("/", "_")), mode=0o755)

    out = base / "out"
    env = dict(os.environ, PATH=os.environ.get("PATH", ""))
    r = subprocess.run([sys.executable, "-m", "pqcinv", "--root", str(img), "-o", str(out)],
                       cwd=ROOT, capture_output=True, text=True, timeout=900, env=env)
    return {"img": img, "host": host, "marker": marker, "out": out, "run": r, "host_key": host_key}


def _bom(image):
    return json.loads((image["out"] / "cbom.cdx.json").read_text())


def _outputs(image):
    for p in image["out"].rglob("*"):
        if p.is_file():
            yield p, p.read_text(errors="replace")


@need("openssl")
def test_image_scan_completes_with_p1(image):
    r = image["run"]
    assert r.returncode == 2, r.stdout[-3000:] + r.stderr[-3000:]
    assert "fehlgeschlagen" not in (image["out"] / "report.md").read_text()


@need("openssl")
def test_nothing_from_the_image_was_executed(image):
    assert os.listdir(str(image["marker"])) == []


@need("openssl")
def test_host_files_behind_symlinks_never_read(image):
    body = image["host_key"].splitlines()[1]
    for p, t in _outputs(image):
        assert body not in t, "host key material in %s" % p
        assert "HostOnly42" not in t, "host token in %s" % p
        assert str(image["host"]) not in t, "host path in %s" % p
    paths = [c.get("evidence", {}).get("occurrences", [{}])[0].get("location", "") for c in _bom(image)["components"]]
    assert not any(x.startswith(("/etc/ssl/private/host.pem", "/srv/leak.pem", "/home/evil", "/etc/secrets"))
                   for x in paths)


@need("openssl")
def test_paths_are_guest_paths_and_metadata_from_image(image):
    bom = _bom(image)
    text = json.dumps(bom)
    assert str(image["img"]) not in text, "host path of the root leaked into the CBOM"
    meta = {p["name"]: p["value"] for p in bom["metadata"]["component"]["properties"]}
    assert meta["pqcinv:scan-target"] == "rootfs"
    assert meta["os:id"] == "debian" and meta["os:family"] == "debian" and meta["os:package-db"] == "dpkg"
    assert meta["kernel"] == "-"
    assert bom["metadata"]["component"]["name"] == "webapp-image"
    assert "/srv/app/key.pem" in text and "/etc/ssl/certs/image-ca.pem" in text
    libs = [c for c in bom["components"] if c.get("purl", "").startswith("pkg:deb/debian/libssl3@3.0.15")]
    assert libs, "libcrypto not attributed to the image's dpkg package"


@need("openssl")
def test_findings_from_image_files(image):
    rows = (image["out"] / "findings.csv").read_text()
    assert "/srv/app/key.pem" in rows
    report = (image["out"] / "report.md").read_text()
    assert "entpacktes Image" in report and "Laufzeitpruefung" in report
    assert "imgowner -rw-r--r--" in report, "owner name must come from the image's /etc/passwd"
    bom = _bom(image)
    names = {c["name"] for c in bom["components"]}
    assert "image-ca" in names
    raw = image["out"] / "raw"
    assert "curve25519-sha256" in (raw / "configs" / "etc_ssh_sshd_config").read_text() or any(
        "curve25519-sha256" in json.dumps(c) for c in bom["components"] if "sshd" in c["name"])
    assert any("X25519MLKEM768" in json.dumps(c) for c in bom["components"] if c["name"].startswith("nginx"))


@need("openssl")
def test_commands_never_reference_image_executables(image):
    log = (image["out"] / "commands.log").read_text()
    for cmd in ("ldconfig -p", "openssl list", "ssh -Q", "sshd -T", "ssh -G", "nginx -T", "postconf", "systemctl",
                "lsblk", "ss -H"):
        assert ("$ " + cmd) not in log, cmd
    assert str(image["img"]) + "/usr/sbin" not in log and str(image["img"]) + "/usr/bin/openssl" not in log


@need("openssl")
def test_cbom_of_image_validates(image):
    v = pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion
    err = v.JsonStrictValidator(SchemaVersion.V1_6).validate_str((image["out"] / "cbom.cdx.json").read_text())
    assert err is None, str(err)[:2000]


def test_root_must_be_a_directory(tmp_path):
    r = subprocess.run([sys.executable, "-m", "pqcinv", "--root", str(tmp_path / "nope"), "-o", str(tmp_path / "o")],
                       cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert r.returncode == 2 and "--root" in r.stderr and not (tmp_path / "o").exists()


def test_implementation_platform_is_a_cyclonedx_enum():
    from pqcinv.output import implementation_platform
    assert implementation_platform("x86_64") == "x86_64"
    assert implementation_platform("aarch64") == "armv8-a"
    assert implementation_platform("riscv64") == "other"
    assert implementation_platform("unbekannt") == "unknown" and implementation_platform("") == "unknown"


def test_image_machine_from_elf_header(tmp_path):
    from pqcinv.cli import image_machine
    from pqcinv.rootfs import RootFS
    hdr = bytearray(64)
    hdr[:6] = b"\x7fELF\x02\x01"
    hdr[18:20] = (183).to_bytes(2, "little")
    w(tmp_path, "bin/sh", "")
    (tmp_path / "bin" / "sh").write_bytes(bytes(hdr))
    assert image_machine(RootFS(str(tmp_path))) == "aarch64"
    (tmp_path / "bin" / "sh").unlink()
    (tmp_path / "bin" / "sh").symlink_to("/../../../../bin/sh")    # host /bin/sh is never read
    assert image_machine(RootFS(str(tmp_path))) == ""


def test_nginx_with_only_a_curve_is_reported(ctx_image):
    from pqcinv.scanners import configs
    w(ctx_image.fs.root, "etc/nginx/conf.d/tls.conf", "server { ssl_ecdh_curve X25519MLKEM768:X25519; }\n")
    configs.scan_tls_configs(ctx_image)
    ng = [a for a in ctx_image.inv.assets if a["name"].startswith("nginx")]
    assert ng and "X25519MLKEM768" in ng[0]["kex"]


def test_image_without_os_release_never_gets_host_platform(ctx_image):
    import platform
    from pqcinv.cli import system_info
    w(ctx_image.fs.root, "etc/os-release", "ID=alpine\n")
    system_info(ctx_image)
    assert ctx_image.inv.system["os_pretty"] == "alpine"
    assert platform.platform() not in json.dumps(ctx_image.inv.system)
    os.unlink(os.path.join(ctx_image.fs.root, "etc/os-release"))
    ctx_image.inv.system.clear()
    system_info(ctx_image)
    assert ctx_image.inv.system["os_pretty"] == "unbekannt" and ctx_image.inv.system["kernel"] == "-"


@pytest.fixture
def ctx_image(tmp_path):
    from pqcinv.core import Context
    (tmp_path / "img").mkdir()
    c = Context(str(tmp_path / "out"), roots=None, probe_network=False, root=str(tmp_path / "img"))
    yield c
    c.cleanup()


# --------------------------------------------------------------------------- security review gate (0008)
@need("ssh-keygen")
def test_ssh_keygen_never_reads_a_sidecar_pub_outside_the_image(ctx_image, tmp_path):
    """ssh-keygen -l -f X also opens X.pub when X looks like a private key: the tool gets a private copy."""
    from pqcinv.scanners import keys
    outside = tmp_path / "outside"
    outside.mkdir()
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "OUTSIDE-ONLY-COMMENT",
                    "-f", str(outside / "id")], check=True)
    root = ctx_image.fs.root
    w(root, "root/.ssh/authorized_keys", "PRIVATE KEY\n")
    os.symlink(str(outside / "id.pub"), os.path.join(root, "root/.ssh/authorized_keys.pub"))
    keys.scan_keys(ctx_image, ["/root"])
    assert "OUTSIDE-ONLY-COMMENT" not in json.dumps(ctx_image.inv.assets, default=str)


def test_include_fan_out_terminates(ctx_image):
    import time
    from pqcinv.scanners import configs, services
    root = ctx_image.fs.root
    w(root, "etc/ssh/sshd_config", "Include /etc/ssh/sshd_config\n" * 8 + "KexAlgorithms sntrup761x25519-sha512\n")
    w(root, "etc/postgresql/postgresql.conf", "include '/etc/postgresql/postgresql.conf'\n" * 8 + "ssl = on\n")
    t0 = time.time()
    conf = configs.parse_sshd_config("/etc/ssh/sshd_config", fs=ctx_image.fs)
    pg = services.parse_pg_conf(os.path.join(root, "etc/postgresql/postgresql.conf"), root)
    assert time.time() - t0 < 5
    assert conf["kexalgorithms"] == ["sntrup761x25519-sha512"] and pg["ssl"] == "on"


def test_huge_sparse_config_is_not_loaded(ctx_image):
    from pqcinv.rootfs import MAX_TEXT
    p = os.path.join(ctx_image.fs.root, "etc/ssh/sshd_config")
    os.makedirs(os.path.dirname(p))
    with open(p, "wb") as f:
        f.truncate(MAX_TEXT + 1)
    assert ctx_image.fs.read_text("/etc/ssh/sshd_config") is None


def test_syft_is_confined_to_the_image(ctx_image, monkeypatch):
    from pqcinv.scanners import software
    calls = []
    monkeypatch.setattr(ctx_image, "have", lambda t: t == "syft")
    monkeypatch.setattr(ctx_image, "run", lambda cmd, **kw: calls.append(cmd) or "")
    software.scan_syft(ctx_image)
    cmd = calls[0]
    assert cmd[2] == "dir:" + ctx_image.fs.root
    assert cmd[cmd.index("--base-path") + 1] == ctx_image.fs.root


# --------------------------------------------------------------------------- correctness review gate (0008)
def _ssh(ctx_image, name):
    return [a for a in ctx_image.inv.assets if a["name"] == name][0]


def test_openssh_modifiers_in_image(ctx_image):
    from pqcinv.scanners import configs
    w(ctx_image.fs.root, "etc/ssh/sshd_config", "KexAlgorithms -diffie-hellman-group1-sha1\n"
                                                "Ciphers -3des-cbc,aes128-cbc\nMACs +hmac-md5\n")
    configs.scan_ssh_files(ctx_image)
    a = _ssh(ctx_image, "OpenSSH-Server (sshd)")
    assert a["kex"] == [] and a["ciphers"] == [] and a["macs"] == ["hmac-md5"]
    assert not any(f.startswith("kein PQ-") for f in a["flags"])
    assert any("+/-/^" in f for f in a["flags"]) and a["extra"]["openssh_modifiers"]["ciphers"]


def test_ssh_config_host_star_is_global(ctx_image):
    from pqcinv.scanners import configs
    w(ctx_image.fs.root, "etc/ssh/ssh_config", "Host *\n    Ciphers aes128-cbc,3des-cbc\n"
                                               "    KexAlgorithms diffie-hellman-group1-sha1\n"
                                               "Host legacy.example\n    Ciphers arcfour\n")
    configs.scan_ssh_files(ctx_image)
    a = _ssh(ctx_image, "OpenSSH-Client (ssh)")
    assert a["ciphers"] == ["aes128-cbc", "3des-cbc"] and a["kex"] == ["diffie-hellman-group1-sha1"]
    assert a["status"] == "broken"


def test_output_dir_pruned_when_root_is_given_through_a_symlink(tmp_path):
    from pqcinv.rootfs import RootFS
    (tmp_path / "img" / "root" / "out" / "raw").mkdir(parents=True)
    (tmp_path / "img" / "root" / "out" / "raw" / "x.pem").write_text("own output")
    (tmp_path / "imglink").symlink_to(tmp_path / "img")
    fs = RootFS(str(tmp_path / "imglink"), exclude=[str(tmp_path / "img" / "root" / "out")])
    assert not any(dp.startswith("/root/out") for dp, _, _ in fs.walk("/root"))


def test_recursive_glob_skips_hidden_directories(ctx_image):
    w(ctx_image.fs.root, "etc/apache2/sites/a.conf", "")
    w(ctx_image.fs.root, "etc/apache2/.git/x/b.conf", "")
    assert ctx_image.fs.glob("/etc/apache2/**/*.conf", recursive=True) == ["/etc/apache2/sites/a.conf"]
