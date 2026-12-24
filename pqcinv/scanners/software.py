"""Krypto-Bibliotheken, unterstuetzte Verfahren, Binaries (Linkage + eigene Implementierungen)."""
import mmap
import os
import re
import stat
import struct

from ..classify import classify
from ..core import failure_reason

# soname-Regex -> (Bibliotheksfamilie, Beschreibung)
CRYPTO_LIBS = [
    (r"^libcrypto\.so", "OpenSSL libcrypto"), (r"^libssl\.so", "OpenSSL libssl"),
    (r"^libgnutls(-openssl|-dane)?\.so", "GnuTLS"), (r"^libgcrypt\.so", "Libgcrypt"),
    (r"^libnettle\.so", "Nettle"), (r"^libhogweed\.so", "Nettle (hogweed, Public-Key)"),
    (r"^libsodium\.so", "libsodium"), (r"^libmbed(crypto|tls|x509)\.so", "Mbed TLS"),
    (r"^libwolfssl\.so", "wolfSSL"), (r"^lib(nss3|softokn3|freebl3|freeblpriv3|ssl3)\.so", "Mozilla NSS"),
    (r"^libk5crypto\.so", "MIT Kerberos (k5crypto)"), (r"^libbotan", "Botan"),
    (r"^libcrypto\+\+\.so|^libcryptopp\.so", "Crypto++"), (r"^liboqs\.so", "liboqs (Open Quantum Safe)"),
    (r"^libtomcrypt\.so", "LibTomCrypt"), (r"^libssh\.so", "libssh"), (r"^libssh2\.so", "libssh2"),
    (r"^libargon2\.so", "libargon2"), (r"^libcrypt\.so", "libxcrypt (Passwort-Hashing)"),
    (r"^libkcapi\.so", "libkcapi (Kernel Crypto API)"), (r"^libtss2-", "TPM2 TSS"),
    (r"^libsecp256k1\.so", "libsecp256k1"), (r"^libmcrypt\.so", "libmcrypt"),
    (r"^libgpgme\.so", "GPGME"), (r"^libb2\.so", "libb2 (BLAKE2)"), (r"^libcryptsetup\.so", "libcryptsetup"),
    (r"^libp11-kit\.so", "p11-kit (PKCS#11)"), (r"^libbcrypt|^libscrypt\.so", "scrypt/bcrypt"),
    (r"^libjitterentropy\.so", "jitterentropy (RNG)"), (r"^libaws-lc|^libcrypto-aws", "AWS-LC"),
]
CRYPTO_LIB_RE = [(re.compile(r), n) for r, n in CRYPTO_LIBS]

# Byte-Signaturen bekannter Konstanten (Indikatoren fuer eingebaute Krypto-Implementierungen)
def _w32(*ws, be=False):
    return b"".join(struct.pack(">I" if be else "<I", w) for w in ws)


def _w64(*ws, be=False):
    return b"".join(struct.pack(">Q" if be else "<Q", w) for w in ws)


_SIGS = {
    "AES (S-Box)": ("AES", [bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")]),
    "AES (inverse S-Box)": ("AES", [bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb")]),
    "AES (T-Tabelle)": ("AES", [_w32(0xc66363a5, 0xf87c7c84), _w32(0xc66363a5, 0xf87c7c84, be=True)]),
    "SHA-256 (K)": ("SHA-256", [_w32(0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5),
                               _w32(0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, be=True)]),
    "SHA-512 (K)": ("SHA-512", [_w64(0x428a2f98d728ae22, 0x7137449123ef65cd),
                               _w64(0x428a2f98d728ae22, 0x7137449123ef65cd, be=True)]),
    "SHA-1 (IV)": ("SHA-1", [_w32(0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0),
                            _w32(0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0, be=True)]),
    "MD5 (T-Tabelle)": ("MD5", [_w32(0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee),
                               _w32(0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, be=True)]),
    "ChaCha20/Salsa20 (sigma)": ("ChaCha20", [b"expand 32-byte k"]),
    "Blowfish (P-Array)": ("Blowfish", [_w32(0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344),
                                        _w32(0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344, be=True)]),
    "DES (S-Box 1)": ("DES", [bytes.fromhex("0e040d01020f0b08030a060c05090007")]),
    "Keccak/SHA-3 (Rundenkonstanten)": ("Keccak", [_w64(0x1, 0x8082, 0x800000000000808a)]),
    "Ed25519 (Kurvenparameter d)": ("Ed25519", [bytes.fromhex(
        "a3785913ca4deb75abd841414d0a700098e879777940c78c73fe6f2bee6c0352")]),
    "NIST P-256 (Parameter b)": ("prime256v1", [
        bytes.fromhex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
        bytes.fromhex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b")[::-1]]),
    "RSA PKCS#1 v1.5 (DigestInfo SHA-256)": ("RSA signature", [
        bytes.fromhex("3031300d060960864801650304020105000420")]),
    "Camellia (Sigma)": ("Camellia", [bytes.fromhex("a09e667f3bcc908b"), bytes.fromhex("8b90cc3b7f669ea0")]),
    "SM4 (S-Box)": ("SM4", [bytes.fromhex("d690e9fecce13db716b614c228fb2c05")]),
    "ML-KEM/Kyber (zetas)": ("ML-KEM", [bytes.fromhex("ecfb0afd99fe13fa"), bytes.fromhex("ed080b0a9a0b1407")]),
    "ML-DSA/Dilithium (zetas)": ("ML-DSA", [bytes.fromhex("00000000f764000002" "31d8ff0355f9ff")]),
}
_SIG_LIST = [(label, alg, pat) for label, (alg, pats) in _SIGS.items() for pat in pats]

EMBED_RE = re.compile(
    rb"(OpenSSL \d\.\d+\.\d+[a-z]?(?:-fips)?(?= )|BoringSSL|LibreSSL \d\.\d+\.\d+|mbed TLS \d\.\d+\.\d+|"
    rb"wolfSSL(?: v?\d\.\d+\.\d+)?|GnuTLS \d\.\d+\.\d+|NSS \d\.\d+(?:\.\d+)? |liboqs \d\.\d+|"
    rb"Go buildinf:|rustls|ring::(?:aead|agreement|signature|digest)|aws-lc|libsodium)")
GO_PKGS = re.compile(rb"crypto/(?:internal/fips140/)?(rsa|ecdsa|ed25519|ecdh|mlkem|tls|sha1|md5|des|rc4|aes|"
                     rb"sha256|sha512|sha3|hmac|dsa|elliptic)\.")
GO_MAP = {"rsa": "RSA", "ecdsa": "ECDSA", "ed25519": "Ed25519", "ecdh": "ECDH", "mlkem": "ML-KEM-768",
          "sha1": "SHA-1", "md5": "MD5", "des": "3DES", "rc4": "RC4", "aes": "AES", "sha256": "SHA-256",
          "sha512": "SHA-512", "sha3": "SHA3", "hmac": "HMAC-SHA256", "dsa": "DSA", "elliptic": "ECDSA"}

SYM_ALGO_RE = re.compile(
    r"(?i)(?<![a-z])(aes(?:128|192|256)?|chacha20|poly1305|rsa|dsa|ecdsa|ecdh|ed25519|ed448|x25519|x448|"
    r"curve25519|curve448|sha1|sha224|sha256|sha384|sha512|sha3|keccak|md5|md4|des3?|rc4|arcfour|"
    r"blowfish|camellia|gost|mlkem|ml_kem|kyber|dilithium|mldsa|ml_dsa|slhdsa|slh_dsa|sphincs|"
    r"ffdhe|dh|salsa20|argon2|scrypt|pbkdf2|hkdf|blake2[bs]?|sm2|sm3|sm4|xmss|lms|siphash)(?![a-z])")
SYM_MAP = {"curve25519": "X25519", "curve448": "X448", "ml_kem": "ML-KEM", "mlkem": "ML-KEM", "kyber": "ML-KEM",
           "dilithium": "ML-DSA", "mldsa": "ML-DSA", "ml_dsa": "ML-DSA", "slhdsa": "SLH-DSA",
           "slh_dsa": "SLH-DSA", "sphincs": "SLH-DSA", "des": "DES", "des3": "3DES", "keccak": "Keccak",
           "sha3": "Keccak", "dh": "DH", "ffdhe": "DH", "rsa": "RSA", "siphash": None}

LIB_DIRS = ["/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/local/lib", "/lib/x86_64-linux-gnu",
            "/usr/lib/x86_64-linux-gnu", "/lib/aarch64-linux-gnu", "/usr/lib/aarch64-linux-gnu"]
DEFAULT_BIN_DIRS = ["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/libexec", "/usr/local", "/opt",
                    "/usr/lib", "/usr/lib64", "/lib", "/lib64", "/snap", "/srv", "/home", "/root"]
SKIP_DIRS = ("/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp", "/usr/lib/debug", "/usr/share/doc",
             "/usr/lib/modules", "/lib/modules", "/var/lib/docker/overlay2", "/snap/core")


# --------------------------------------------------------------------- ELF parser
def elf_needed(f, data):
    """DT_NEEDED-Eintraege einer ELF-Datei (minimaler Parser, nur lesend)."""
    try:
        if data[:4] != b"\x7fELF":
            return None
        is64 = data[4] == 2
        end = "<" if data[5] == 1 else ">"
        if is64:
            phoff, = struct.unpack_from(end + "Q", data, 0x20)
            phentsize, phnum = struct.unpack_from(end + "HH", data, 0x36)
        else:
            phoff, = struct.unpack_from(end + "I", data, 0x1C)
            phentsize, phnum = struct.unpack_from(end + "HH", data, 0x2A)
        loads, dyn = [], None
        for i in range(phnum):
            o = phoff + i * phentsize
            if is64:
                p_type, _, p_off, p_vaddr, _, p_filesz = struct.unpack_from(end + "IIQQQQ", data, o)
            else:
                p_type, p_off, p_vaddr, _, p_filesz = struct.unpack_from(end + "IIIII", data, o)
            if p_type == 1:
                loads.append((p_vaddr, p_off, p_filesz))
            elif p_type == 2:
                dyn = (p_off, p_filesz)
        if not dyn:
            return []          # statisch gelinkt
        ent = 16 if is64 else 8
        fmt = end + ("qQ" if is64 else "iI")
        needed, strtab = [], None
        for o in range(dyn[0], dyn[0] + dyn[1], ent):
            tag, val = struct.unpack_from(fmt, data, o)
            if tag == 0:
                break
            if tag == 1:
                needed.append(val)
            elif tag == 5:
                strtab = val
        if strtab is None:
            return []
        stroff = next((off + strtab - va for va, off, sz in loads if va <= strtab < va + sz), None)
        if stroff is None:
            return []
        res = []
        for n in needed:
            e = data.find(b"\0", stroff + n)
            res.append(data[stroff + n:e].decode(errors="replace"))
        return res
    except (struct.error, IndexError, ValueError):
        return []


def lib_family(soname):
    for rx, n in CRYPTO_LIB_RE:
        if rx.search(soname):
            return n
    return None


# Downloaded third-party code: module and package caches of language toolchains. Test keys and token-like strings in
# there belong to the package, never to this host (0018). Group 1 is the cache directory. "pkg/mod" is only the Go
# module cache with its "module@version" or "cache" entries; a project may have a directory of that name.
DOWNLOAD_CACHE = re.compile(r"^(.*?/(?:pkg/mod(?=/(?:cache/|[^@]*@v\d))|\.cargo/(?:registry|git)|\.rustup/toolchains|"
                            r"\.npm/_cacache|\.m2/repository|\.gradle/caches|\.pnpm-store|\.local/share/pnpm/store|"
                            r"\.yarn/(?:cache|berry/cache)|\.nuget/packages))/", re.S)


def iter_files(roots, skip=SKIP_DIRS, fs=None):
    """Regular files (no symlinks, no special files) below the given guest directories, each inode once.
    ``fs``: RootFS of the scan; None means the host."""
    if fs is None:
        from ..core import _HOST_FS as fs
    seen = set()
    for root in roots:
        if not fs.isdir(root):
            continue
        # An explicitly requested root wins over the skip list (e.g. --key-paths /tmp/x).
        rs = root.rstrip("/") + "/"
        rskip = tuple(s for s in skip if not rs.startswith(s.rstrip("/") + "/"))
        for dp, dns, fns in fs.walk(root):
            if dp.startswith(rskip):
                dns[:] = []
                continue
            dns[:] = [d for d in dns if not os.path.join(dp, d).startswith(rskip)]
            for fn in fns:
                p = os.path.join(dp, fn)
                try:
                    st = fs.lstat(p)
                except (OSError, ValueError):
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                k = (st.st_dev, st.st_ino)
                if k in seen:
                    continue
                seen.add(k)
                yield p, st


# ---------------------------------------------------------------- Bibliotheken
def scan_libraries(ctx):
    ctx.log("[libs] Krypto-Bibliotheken und unterstuetzte Verfahren")
    inv = ctx.inv
    found = 0
    fs = ctx.fs
    # the ldconfig cache describes the host, never an image (0008)
    out = ctx.run(["ldconfig", "-p"], raw="libs/ldconfig.txt") if ctx.live and ctx.have("ldconfig") else ""
    for line in out.splitlines():
        m = re.match(r"\s*(\S+) \(([^)]*)\) => (\S+)", line)
        if not m:
            continue
        soname, arch, path = m.groups()
        fam = lib_family(soname)
        if fam:
            found += 1
            inv.lib(fam, paths={path}, packages={ctx.pkg_of(path)} - {""}, sonames={soname})
    if not found:
        # musl (Alpine) has no ldconfig cache: walk the standard library directories instead
        ctx.cmdlog.write("$ python: Bibliotheksverzeichnisse nach Krypto-sonames durchsuchen (kein ldconfig-Cache)\n")
        dirs = list(LIB_DIRS)
        if not ctx.live:     # images of any architecture: all multiarch directories
            dirs += [d for d in fs.glob("/usr/lib/*-linux-*") + fs.glob("/lib/*-linux-*") if d not in dirs]
        for d in dirs:
            for path in fs.glob(os.path.join(d, "lib*.so*")):
                fam = lib_family(os.path.basename(path))
                if fam:
                    inv.lib(fam, paths={path}, packages={ctx.pkg_of(path)} - {""},
                            sonames={os.path.basename(path)})
    versions = ctx.pkgdb.versions()
    ctx.pkg_versions = versions
    ctx.save_raw("libs/packages.tsv", "\n".join("%s\t%s" % kv for kv in sorted(versions.items())))
    for name, d in inv.libraries.items():
        d["versions"] = {p: versions.get(p, "") for p in d.get("packages", set())}

    # Verfahren pro Bibliothek: Werkzeug-Abfragen + exportierte Symbole. Die Werkzeuge beschreiben den
    # scannenden Host - im Image-Modus nur Symboltabellen der Bibliotheken des Images (0008).
    if not ctx.live:
        ctx.note("Image-Scan: unterstuetzte Verfahren der Bibliotheken nur aus Symboltabellen (readelf); "
                 "openssl list, ssh -Q, gnutls-cli und gpg beschreiben den scannenden Host und entfallen")
    if ctx.live and ctx.have("openssl"):
        ver = ctx.run(["openssl", "version", "-a"], raw="libs/openssl-version.txt")
        ctx.inv.system["openssl_version"] = ver.splitlines()[0] if ver else ""
        algs = set()
        for what in ("-digest-algorithms", "-cipher-algorithms", "-public-key-algorithms",
                     "-kem-algorithms", "-signature-algorithms", "-key-exchange-algorithms",
                     "-providers", "-key-managers"):
            o = ctx.run(["openssl", "list", what], raw="libs/openssl-list%s.txt" % what)
            for line in o.splitlines():
                for tok in re.findall(r"[A-Za-z0-9][A-Za-z0-9_\-./]+", line):
                    if classify(tok):
                        algs.add(tok)
        groups = ctx.run(["openssl", "list", "-tls-groups"], raw="libs/openssl-tls-groups.txt") \
            if "3." in ctx.inv.system["openssl_version"] else ""
        for g in re.split(r"[:\s]+", groups):
            if g and classify(g):
                algs.add(g)
        ciphers = ctx.run(["openssl", "ciphers", "-v", "ALL:COMPLEMENTOFALL"], raw="libs/openssl-ciphers.txt")
        ctx.inv.system["openssl_ciphersuites"] = [l.split()[0] for l in ciphers.splitlines() if l.strip()]
        for a in algs:
            inv.algo(a, where="OpenSSL (openssl list)", source="library")
        inv.lib("OpenSSL libcrypto", algorithms=algs, probe="openssl list")
        ctx.inv.system["openssl_pqc"] = any(classify(a)["status"] in ("safe", "hybrid") and
                                            classify(a)["family"] in ("ML-KEM", "ML-DSA", "SLH-DSA", "Hybrid-KEM")
                                            for a in algs)
    if ctx.live and ctx.have("gnutls-cli"):
        o = ctx.run(["gnutls-cli", "--list"], raw="libs/gnutls-cli-list.txt")
        algs = set()
        for line in o.splitlines():
            if re.match(r"(Ciphers|MACs|Key Exchange Algorithms|Groups|PK-signatures|Public Key Systems):", line):
                for tok in re.split(r",\s*", line.split(":", 1)[1]):
                    tok = tok.strip()
                    if tok and classify(tok):
                        algs.add(tok)
        for a in algs:
            inv.algo(a, where="GnuTLS (gnutls-cli --list)", source="library")
        inv.lib("GnuTLS", algorithms=algs, probe="gnutls-cli --list")
    if ctx.live and ctx.have("ssh"):
        algs = set()
        for q in ("kex", "key", "cipher", "mac", "sig"):
            o = ctx.run(["ssh", "-Q", q], raw="libs/ssh-Q-%s.txt" % q)
            algs.update(x.strip() for x in o.splitlines() if x.strip() and classify(x.strip()))
        ctx.inv.system["openssh_supported"] = sorted(algs)
        ctx.inv.system["openssh_version"] = ctx.run(["ssh", "-V"], raw="libs/ssh-V.txt").strip()
        for a in algs:
            inv.algo(a, where="OpenSSH (ssh -Q)", source="library")
    if ctx.live and ctx.have("gpg"):
        o = ctx.run(["gpg", "--version"], raw="libs/gpg-version.txt")
        algs = set()
        for line in o.splitlines():
            m = re.match(r"(Pubkey|Cipher|Hash|Compression):\s*(.*)", line)
            if m and m.group(1) != "Compression":
                algs.update(t.strip() for t in m.group(2).split(",") if classify(t.strip()))
        for a in algs:
            inv.algo(a, where="GnuPG/Libgcrypt (gpg --version)", source="library")
        inv.lib("Libgcrypt", algorithms=algs, probe="gpg --version")

    # Symboltabellen jeder Krypto-Bibliothek -> unterstuetzte Primitive
    if ctx.have("readelf"):
        for name, d in inv.libraries.items():
            found = set()
            for path in sorted(d["paths"])[:3]:
                with fs.tool_file(path, ctx.tmp) as hp:
                    o = ctx.run(["readelf", "--dyn-syms", "-W", hp], record=True, timeout=60) if hp else ""
                for line in o.splitlines():
                    parts = line.split()
                    if len(parts) < 8 or parts[6] == "UND":
                        continue
                    for m in SYM_ALGO_RE.finditer(parts[7].replace("_", " ")):
                        tok = m.group(1).lower()
                        tok = SYM_MAP.get(tok, tok)
                        if tok and classify(tok):
                            found.add(classify(tok)["name"])
            d["symbol_algorithms"] = found
            for a in found:
                inv.algo(a, where="%s (exportierte Symbole)" % name, source="library")
    ctx.save_raw("libs/crypto-libraries.txt", "\n".join(
        "%s\t%s\t%s" % (n, ",".join(sorted(d["paths"])), ",".join("%s=%s" % kv for kv in d.get("versions", {}).items()))
        for n, d in sorted(inv.libraries.items())))

    # Sprach-Oekosysteme (Python/Java/Node/Go-Module), ohne syft: Dateisystem-Heuristik
    scan_language_libs(ctx)


LANG_LIBS = [
    (r"/(cryptography)-([\d.]+)\.dist-info$", "Python cryptography (pyca)"),
    (r"/(pycryptodomex?)-([\d.]+)\.dist-info$", "PyCryptodome"),
    (r"/(pycrypto)-([\d.]+)[.-].*info$", "PyCrypto (veraltet!)"),
    (r"/(PyNaCl)-([\d.]+)\.dist-info$", "PyNaCl (libsodium)"),
    (r"/(pyOpenSSL)-([\d.]+)\.dist-info$", "pyOpenSSL"),
    (r"/(paramiko)-([\d.]+)\.dist-info$", "Paramiko (SSH)"),
    (r"/(oqs|liboqs[-_]python)-([\d.]+)\.dist-info$", "liboqs-python"),
    (r"/(bcprov[\w-]*?)-([\d.]+)\.jar$", "Bouncy Castle (Java)"),
    (r"/(bcpkix[\w-]*?)-([\d.]+)\.jar$", "Bouncy Castle PKIX (Java)"),
    (r"/node_modules/(node-forge|crypto-js|jsrsasign|tweetnacl|elliptic|@noble/[\w-]+)/package\.json$", "JS-Kryptobibliothek"),
]


def scan_language_libs(ctx):
    fs = ctx.fs
    roots = [r for r in ("/usr/lib/python3", "/usr/local/lib", "/usr/lib/python3/dist-packages", "/opt",
                         "/usr/share/java", "/home", "/root", "/srv", "/var/www", "/usr/lib/node_modules")
             if fs.isdir(r)]
    rxs = [(re.compile(r), n) for r, n in LANG_LIBS]
    hits = []
    for root in roots:
        for dp, dns, fns in fs.walk(root):
            if dp.count("/") > 12 or dp.startswith(SKIP_DIRS):
                dns[:] = []
                continue
            for n in dns + fns:
                p = os.path.join(dp, n)
                for rx, fam in rxs:
                    m = rx.search(p)
                    if m:
                        ver = m.group(2) if m.lastindex and m.lastindex >= 2 else ""
                        hits.append((fam, m.group(1), ver, p))
    seen = set()
    for fam, name, ver, p in hits:
        if (fam, p) in seen:
            continue
        seen.add((fam, p))
        ctx.inv.lib(fam, paths={p}, versions={name: ver}, ecosystem="language")
    ctx.save_raw("libs/language-crypto-libs.tsv", "\n".join("\t".join(h) for h in hits))


# ------------------------------------------------------------------- Binaries
def scan_binaries(ctx, dirs=None, deep=True):
    ctx.log("[binaries] Binaries: Linkage an Krypto-Bibliotheken und eingebettete Krypto (Konstanten-Suche)")
    inv = ctx.inv
    dirs = dirs or DEFAULT_BIN_DIRS
    fs = ctx.fs
    known_lib_paths = {fs.realpath(p) for d in inv.libraries.values() for p in d["paths"]}
    rows, n_elf = [], 0
    ctx.cmdlog.write("$ python: ELF-Dateien unter %s; DT_NEEDED parsen; Byte-Signaturen (AES-S-Box, SHA-K, "
                     "Ed25519-d, P-256-b, ML-KEM-zetas ...) + eingebettete Versionsstrings suchen\n" % " ".join(dirs))
    for path, st in iter_files(dirs, fs=fs):
        if st.st_size < 64 or st.st_size > 512 * 1024 * 1024:
            continue
        try:
            with fs.open(path, "rb") as f:
                if f.read(4) != b"\x7fELF":
                    continue
                mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        except (OSError, ValueError):
            continue
        n_elf += 1
        try:
            needed = elf_needed(f, mm) or []
            crypto_needed = sorted({lib_family(n) for n in needed if lib_family(n)})
            pkg = None
            for fam in crypto_needed:
                d = inv.libraries.get(fam) or inv.lib(fam)
                pkg = pkg if pkg is not None else ctx.pkg_of(path)
                d["users"].add(path)
            is_crypto_lib = fs.realpath(path) in known_lib_paths or lib_family(os.path.basename(path))
            consts, embedded, go_algs = set(), set(), set()
            if deep and not is_crypto_lib:
                for label, alg, pat in _SIG_LIST:      # mmap.find (memmem) ist ~50x schneller als Regex
                    if mm.find(pat) != -1:
                        consts.add((label, alg))
                for m in EMBED_RE.finditer(mm):
                    embedded.add(m.group(1).decode(errors="replace").strip())
                if "Go buildinf:" in embedded:
                    go_algs = {GO_MAP[x.decode()] for x in set(GO_PKGS.findall(mm)) if x.decode() in GO_MAP}
        finally:
            mm.close()
        if crypto_needed:
            rows.append((path, ",".join(crypto_needed)))
        if consts or (embedded - {"Go buildinf:"} and crypto_needed == []) or go_algs or (
                embedded - {"Go buildinf:"} and any(e.split()[0] not in " ".join(crypto_needed) for e in embedded)):
            pkg = ctx.pkg_of(path)
            algs = sorted({a for _, a in consts} | go_algs)
            lang = "Go" if "Go buildinf:" in embedded else ("Rust" if any(e.startswith(("rustls", "ring::")) for e in embedded) else "")
            linked_words = {w.split()[0].lower() for w in crypto_needed} | {"mozilla"}
            emb = sorted(e for e in embedded if e != "Go buildinf:" and not (
                e.split()[0].lower().replace("nss", "mozilla") in linked_words))
            if lang == "Go":
                kind = "Go-Binary (statisch gelinkte Go-Kryptographie)"
            elif emb and not crypto_needed:
                kind = "statisch eingebettete Krypto-Bibliothek"
            elif consts and not crypto_needed:
                kind = "eigene/statische Krypto-Implementierung (Kandidat)"
            else:
                kind = "Krypto-Konstanten trotz dynamischer Krypto-Bibliothek (Teil-Implementierung)"
            inv.add("binary", os.path.basename(path), path=path, package=pkg, detail=kind,
                    linked=crypto_needed, embedded=emb, constants=sorted(l for l, _ in consts),
                    algorithms=algs, language=lang)
    ctx.inv.system["elf_scanned"] = n_elf
    ctx.save_raw("binaries/linked-crypto.tsv", "path\tcrypto_libs\n" + "\n".join("\t".join(r) for r in rows))
    ctx.log("   %d ELF-Dateien geprueft, %d linken Krypto-Bibliotheken, %d mit eigener/eingebetteter Krypto"
            % (n_elf, len(rows), sum(1 for a in inv.assets if a["kind"] == "binary")))


def _inside(path, root):
    path, root = os.path.realpath(path), os.path.realpath(root)
    return path == root or path.startswith(root.rstrip("/") + "/")


# -------------------------------------------------------- optional: syft-SBOM
SYFT_CRYPTO = re.compile(r"(?i)^(openssl|libssl|libcrypto|gnutls|libgcrypt|nettle|libsodium|mbedtls|wolfssl|nss|"
                         r"boringssl|botan|cryptopp|liboqs|oqs|cryptography|pycryptodome|pycryptodomex|pynacl|pyopenssl|"
                         r"paramiko|bcprov|bcpkix|bc-fips|bouncycastle|node-forge|crypto-js|jsrsasign|tweetnacl|"
                         r"golang\.org/x/crypto|github\.com/cloudflare/circl|ring|rustls|aws-lc|openssh|libssh2?)\b")


# syft's defaults are made for images and single projects (0019). On a whole host they start `go list` for every go.mod,
# which downloads modules and takes hours with a filled module cache, and hash every file that belongs to a package.
# syft also opens every file below the scanned directory once to detect its type. On a cold disk that is most of the
# run time, so directories and file types that never declare a package are left out.
SYFT_ENV = {"SYFT_CHECK_FOR_APP_UPDATE": "false", "SYFT_GOLANG_USE_PACKAGES_LIB": "false", "GOPROXY": "off",
            "GOTOOLCHAIN": "local"}
SYFT_TIMEOUT_MIN = 60
# language packages plus conda; the libs module covers system packages
SYFT_CATALOGERS = "-file,language,+conda-meta-cataloger"
# the directories of DOWNLOAD_CACHE as syft patterns: downloaded, not installed
SYFT_CACHES = ("go/pkg/mod", ".cargo/registry", ".cargo/git", ".rustup/toolchains", ".npm/_cacache", ".m2/repository",
               ".gradle/caches", ".pnpm-store", ".local/share/pnpm/store", ".yarn/cache", ".yarn/berry/cache",
               ".nuget/packages", ".cache", ".git/objects", ".local/share/containers/storage/overlay")
SYFT_SKIP_DIRS = tuple(d.lstrip("/") for d in SKIP_DIRS) + (
    "boot", "usr/include", "usr/src", "usr/share/fonts", "usr/share/icons", "usr/share/info", "usr/share/locale",
    "usr/share/man", "usr/share/zoneinfo", "var/cache", "var/lib/containers/storage/overlay", "var/lib/dpkg", "var/log")
# source, documentation, media: packages are declared in metadata, lock files, archives and binaries
SYFT_SKIP_TYPES = ("a bmp c cc cjs class cpp css csv erb gif go gz h hh hpp htm html ico java jpeg jpg js jsx less log lua "
                   "map md mjs mo mp3 mp4 o ogg otf pdf php pl pm png po py pyc pyi pyo rb rs rst scss sh sql svg ts tsx "
                   "ttf wav webp woff woff2 xz zst").split()
SHARED_FS = re.compile(r"^(nfs\d?|cifs|smb3|smbfs|9p|virtiofs|vboxsf|vmhgfs|afs|ceph|glusterfs|fuse\..+)$")


def shared_mounts(text):
    """Mount points of network and shared file systems (NFS, SMB, VM shared folders, FUSE) from /proc/self/mounts."""
    out = set()
    for line in text.splitlines():
        f = line.split(" ")
        if len(f) > 2 and SHARED_FS.match(f[2]):
            p = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), f[1])
            if not any((p + "/").startswith("/" + d + "/") for d in SYFT_SKIP_DIRS):
                out.add(p)
    return sorted(out)


def _syft_step(stderr):
    """Last finished step from the output of `syft -v`, for the progress line."""
    done = re.findall(r"task completed .*task=([\w-]+)", stderr)
    return done[-1] if done else ""


def scan_syft(ctx, limit_min=SYFT_TIMEOUT_MIN):
    """Falls syft installiert ist: SBOM des Dateisystems erzeugen und Krypto-Pakete aller Oekosysteme uebernehmen."""
    if not ctx.have("syft"):
        ctx.note("syft nicht installiert - Krypto-Pakete aus pip/npm/Maven/Go nur per Dateisystem-Heuristik erfasst "
                 "(install.sh installiert syft)")
        return
    ctx.log("[sbom] SBOM mit syft (alle Paket-Oekosysteme) -> Krypto-Pakete")
    path = os.path.join(ctx.raw, "sbom", "syft.cdx.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # syft takes excludes relative to the scanned directory only: "./", "*/" or "**/", never "/proc/**"
    if ctx.live:
        target, base = "dir:/", []
        own = sorted({ctx.out.lstrip("/"), os.path.realpath(ctx.out).lstrip("/")})
        shared = shared_mounts(ctx.fs.read_text("/proc/self/mounts") or "")
        if shared:
            ctx.note("syft: Netz- und Freigabe-Dateisysteme nicht durchsucht (%d): %s" % (len(shared), ", ".join(shared)))
        own += [p.lstrip("/") for p in shared]
    else:
        target = "dir:" + ctx.fs.root
        base = ["--base-path", ctx.fs.root]       # syft: never follow links above the image root
        own = [ctx.fs.guest(ctx.out).lstrip("/")] if _inside(ctx.out, ctx.fs.root) else []
    excl = ["./%s/**" % d for d in list(SYFT_SKIP_DIRS) + own]
    # syft reads *.cdx.json files as package lists: earlier scans are not installed software
    excl += ["**/cbom.cdx.json", "**/raw/sbom/**"]
    excl += ["**/%s/**" % d for d in SYFT_CACHES]
    excl.append("**/*.{%s}" % ",".join(SYFT_SKIP_TYPES))
    # -v: the reason of a failure (0018) and the duration of every step go to stderr, kept in raw/
    args = ["syft", "scan", target, "-o", "cyclonedx-json=" + path, "-v", "--select-catalogers=" + SYFT_CATALOGERS] + base
    for e in excl:
        args += ["--exclude", e]
    if os.path.exists(path):
        os.unlink(path)               # reused output directory: never read an earlier run's SBOM as this one
    res = {}
    ctx.run(args, timeout=limit_min * 60 or None, env=dict(SYFT_ENV, SYFT_CACHE_DIR=os.path.join(ctx.tmp, "syft")), result=res,
            progress="syft", step=_syft_step)
    if res.get("stderr"):
        ctx.save_raw("sbom/syft-stderr.txt", res["stderr"])
    import json
    try:
        bom = json.load(open(path))
    except (OSError, ValueError):
        try:
            if os.path.getsize(path) == 0:
                os.unlink(path)       # syft creates the file first: an empty SBOM would look like a result
        except OSError:
            pass
        ctx.note("syft lieferte keine SBOM (%s) - Krypto-Pakete aus pip/npm/Maven/Go nur per Dateisystem-Heuristik "
                 "erfasst" % failure_reason(res))
        return
    if res.get("rc"):
        ctx.note("syft meldete einen Fehler, SBOM moeglicherweise unvollstaendig (%s)" % failure_reason(res))
    n = 0
    versions = {}
    for c in bom.get("components", []):
        name = c.get("name", "")
        if c.get("type") in ("file", "operating-system"):
            continue      # syft also lists the files that belong to packages
        if not (SYFT_CRYPTO.search(name) or SYFT_CRYPTO.search(name.split("/")[-1])):
            continue
        purl = c.get("purl", "")
        eco = purl.split("/")[0].replace("pkg:", "") if purl else "?"
        if eco in ("deb", "rpm", "alpm", "apk"):
            continue      # Systempakete deckt scan_libraries bereits ab
        # a directory scan names files relative to the scanned directory
        locs = {"/" + p.get("value", "").lstrip("/") for p in c.get("properties", []) if p.get("name", "").endswith("location:0:path")}
        key = "%s (%s)" % (name, eco)
        versions.setdefault(key, set()).add(c.get("version") or "")
        ctx.inv.lib(key, paths=locs or {purl}, versions={name: ", ".join(sorted(versions[key] - {""}))},
                    ecosystem="language", purl=purl)
        n += 1
    ctx.log("   %d Krypto-Pakete aus syft-SBOM (ohne Systempakete)" % n)
