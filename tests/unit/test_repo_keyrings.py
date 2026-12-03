import pytest

from pqcinv.output import prioritize
from pqcinv.scanners.keys import hint, is_repo_keyring


@pytest.mark.parametrize("path,user", [
    ("/etc/apt/trusted.gpg.d/debian-archive.asc", "APT"),
    ("/etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-41-x86_64", "RPM (dnf/yum/zypper)"),
    ("/usr/lib/rpm/gnupg/keys/gpg-pubkey-29b700a4.asc", "RPM (zypper)"),
    ("/usr/share/pacman/keyrings/archlinux.gpg", "pacman"),
    ("/etc/apk/keys/alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub", "apk"),
])
def test_repo_keyrings_of_all_families(path, user):
    assert is_repo_keyring(path)
    assert user in str(hint(path))


def test_repo_key_is_distribution_trust_anchor(ctx):
    for i, path in enumerate(("/etc/apk/keys/a.rsa.pub", "/etc/pki/rpm-gpg/RPM-GPG-KEY-x", "/home/u/k.pub")):
        ctx.inv.add("public-key", "k%d" % i, path=path, algorithms=["RSA-2048"], status="vulnerable")
    prioritize(ctx)
    prio = {a["path"]: a["priority"] for a in ctx.inv.assets}
    assert prio["/etc/apk/keys/a.rsa.pub"] == 4
    assert prio["/etc/pki/rpm-gpg/RPM-GPG-KEY-x"] == 4
    assert prio["/home/u/k.pub"] == 3
