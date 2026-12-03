import pytest

from pqcinv.classify import classify, split_suite, worst

CASES = [
    # raw name, normalised name, status
    ("RSA", "RSA", "vulnerable"),
    ("rsaEncryption", "RSA", "vulnerable"),
    ("sha256WithRSAEncryption", "RSA", "vulnerable"),
    ("RSA-1024", "RSA-1024", "broken"),
    ("rsa2048", "RSA-2048", "vulnerable"),
    ("rsa-sha2-512", "RSA", "vulnerable"),
    ("RSA-SHA512/224", "RSA", "vulnerable"),
    ("RSA-RIPEMD160", "RSA", "vulnerable"),
    ("sha1WithRSAEncryption", "RSA (SHA-1/MD5)", "broken"),
    ("ecdsa-sha2-nistp256", "ECDSA-P256", "vulnerable"),
    ("id-ecPublicKey prime256v1", "EC-P256", "vulnerable"),
    ("secp384r1", "EC-P384", "vulnerable"),
    ("X25519", "X25519", "vulnerable"),
    ("curve25519-sha256@libssh.org", "X25519", "vulnerable"),
    ("ssh-ed25519", "Ed25519", "vulnerable"),
    ("ssh-dss", "DSA", "broken"),
    ("diffie-hellman-group1-sha1", "DH-1024", "broken"),
    ("diffie-hellman-group14-sha256", "DH-2048", "vulnerable"),
    ("diffie-hellman-group-exchange-sha256", "DH", "vulnerable"),
    ("ffdhe3072", "DH-3072", "vulnerable"),
    ("sntrup761x25519-sha512@openssh.com", "X25519+sNTRUP761", "hybrid"),
    ("mlkem768x25519-sha256", "X25519+ML-KEM-768", "hybrid"),
    ("X25519MLKEM768", "X25519+ML-KEM-768", "hybrid"),
    ("ML-KEM-1024", "ML-KEM-1024", "safe"),
    ("ML-DSA-87", "ML-DSA-87", "safe"),
    ("SLH-DSA-SHA2-128s", "SLH-DSA", "safe"),
    ("aes256-gcm@openssh.com", "AES-256-GCM", "safe"),
    ("aes128-ctr", "AES-128-CTR", "safe"),
    ("AES-128-ECB", "AES-128-ECB", "legacy"),
    ("aes-xts-plain64 512", "AES-256-XTS", "safe"),
    ("chacha20-poly1305@openssh.com", "ChaCha20-Poly1305", "safe"),
    ("DES-CBC3-SHA", "3DES", "broken"),
    ("RC4", "RC4", "broken"),
    ("MD5", "MD5", "broken"),
    ("SHA1", "SHA-1", "broken"),
    ("hmac-sha1", "HMAC-SHA1", "legacy"),
    ("hmac-sha2-512-etm@openssh.com", "HMAC-SHA512", "safe"),
    ("umac-64@openssh.com", "UMAC-64", "legacy"),
    ("SHA384", "SHA-384", "safe"),
    ("yescrypt", "yescrypt", "safe"),
    ("md5crypt", "md5crypt", "broken"),
    ("Keccak", "SHA3/Keccak", "safe"),
    # 0009: database password auth, DNSSEC mnemonics, Kubernetes secretbox
    ("scram-sha-256", "SCRAM-SHA-256", "safe"),
    ("SCRAM-SHA-1", "SCRAM-SHA-1", "legacy"),
    ("mysql_native_password", "MySQL-native-password (SHA-1)", "broken"),
    ("caching_sha2_password", "caching_sha2_password", "safe"),
    ("sha256_password", "caching_sha2_password", "safe"),
    ("secretbox", "XSalsa20-Poly1305", "safe"),
    ("RSASHA1", "RSA (SHA-1/MD5)", "broken"),
    ("RSASHA1-NSEC3-SHA1", "RSA (SHA-1/MD5)", "broken"),
    ("RSAMD5", "RSA (SHA-1/MD5)", "broken"),
    ("RSASHA256", "RSA", "vulnerable"),
    ("DSA-NSEC3-SHA1", "DSA", "broken"),
    ("ECDSAP256SHA256", "ECDSA-P256", "vulnerable"),
    ("ECDSAP384SHA384", "ECDSA-P384", "vulnerable"),
    ("ED25519", "Ed25519", "vulnerable"),
    ("ED448", "Ed448", "vulnerable"),
    ("X25519Kyber768Draft00", "X25519+Kyber768 (Draft)", "hybrid"),
    ("aes256-cts-hmac-sha1-96", "AES-256", "safe"),
    ("arcfour-hmac", "RC4", "broken"),
    ("des3-cbc-sha1", "3DES", "broken"),
]


@pytest.mark.parametrize("raw,name,status", CASES)
def test_classify(raw, name, status):
    c = classify(raw)
    assert c is not None, raw
    assert (c["name"], c["status"]) == (name, status)


def test_unknown_names_are_not_classified():
    for raw in ("", "foo", "zlib", "gzip"):
        assert classify(raw) is None


@pytest.mark.parametrize("name,cnsa2,level", [
    ("AES-256-GCM", True, 5), ("AES-128-GCM", False, 1), ("SHA-256", False, 2), ("SHA-512", True, 5),
    ("ML-KEM-768", False, 3), ("ML-KEM-1024", True, 5), ("ML-DSA-87", True, 5),
])
def test_cnsa2_and_nist_level(name, cnsa2, level):
    c = classify(name)
    assert c["cnsa2"] is cnsa2 and c["nist_level"] == level


def test_vulnerable_algorithms_carry_pqc_recommendation():
    assert "ML-DSA" in classify("ECDSA-P256")["recommendation"]
    assert "ML-KEM" in classify("X25519")["recommendation"]


@pytest.mark.parametrize("suite,parts", [
    ("ECDHE-RSA-AES128-GCM-SHA256", ["ECDH", "RSA", "SHA-256", "AES-128-GCM"]),
    ("TLS_AES_256_GCM_SHA384", ["AES-256-GCM", "SHA-384"]),
    ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", ["ECDH", "ECDSA", "AES-256-GCM", "SHA-384"]),
    ("AES256-SHA", ["RSA", "HMAC-SHA1", "AES-256"]),
    ("DES-CBC3-SHA", ["RSA", "HMAC-SHA1", "3DES"]),
])
def test_split_suite(suite, parts):
    assert [classify(p)["name"] for p in split_suite(suite)] == parts


def test_worst_orders_by_severity():
    assert worst(["safe", "hybrid", "vulnerable"]) == "vulnerable"
    assert worst(["safe", "broken", "vulnerable"]) == "broken"
    assert worst([]) == "unknown"
