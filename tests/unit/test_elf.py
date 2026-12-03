import mmap
import os
import shutil
import struct
import sys

from pqcinv.scanners.software import _SIG_LIST, elf_needed, lib_family


def _needed_of(path):
    with open(path, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            return elf_needed(f, mm)
        finally:
            mm.close()


def test_elf_needed_reads_python_interpreter():
    exe = os.path.realpath(sys.executable)
    needed = _needed_of(exe)
    assert needed is not None
    # every dynamically linked Linux binary needs a libc (glibc or musl)
    if needed:
        assert any("libc" in n for n in needed)


def test_elf_needed_rejects_non_elf(tmp_path):
    p = tmp_path / "x"
    p.write_bytes(b"#!/bin/sh\necho hi\n" * 10)
    assert _needed_of(str(p)) is None


def test_elf_needed_survives_truncated_header(tmp_path):
    p = tmp_path / "broken.so"
    p.write_bytes(b"\x7fELF\x02\x01\x01" + b"\0" * 57 + struct.pack("<Q", 10 ** 9))
    assert _needed_of(str(p)) == []


def test_lib_family_mapping():
    assert lib_family("libcrypto.so.3") == "OpenSSL libcrypto"
    assert lib_family("libgnutls.so.30") == "GnuTLS"
    assert lib_family("libnss3.so") == "Mozilla NSS"
    assert lib_family("libz.so.1") is None


def test_constant_signatures_are_unique_and_long_enough():
    pats = [p for _, _, p in _SIG_LIST]
    assert all(len(p) >= 8 for p in pats), "short signatures cause false positives"
    assert len(pats) == len(set(pats))


def test_openssl_binary_links_crypto_library():
    ossl = shutil.which("openssl")
    if not ossl:
        return
    needed = _needed_of(os.path.realpath(ossl)) or []
    assert any(lib_family(n) for n in needed) or needed == []   # [] = statically linked build
