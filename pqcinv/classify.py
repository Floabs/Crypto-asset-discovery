"""Einstufung kryptographischer Verfahren hinsichtlich Quantensicherheit.

Grundlagen:
  * Shor-Algorithmus bricht RSA, DSA, DH, ECDH, ECDSA, EdDSA (alles auf Faktorisierung /
    diskretem Logarithmus) vollstaendig  -> "vulnerable" (quantum-unsicher).
  * Grover halbiert effektiv die Sicherheit symmetrischer Verfahren/Hashes; AES-128 bleibt
    nach NIST (Level 1) tragfaehig, CNSA 2.0 verlangt aber AES-256 und SHA-384/512.
  * PQC-Standards: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), SP 800-208 (LMS/XMSS).
  * Stand 2026-12: Anthropic hat einen quasi-polynomiellen QUANTEN-Angriff auf strukturierte (Modul-)
    Gitterprobleme veroeffentlicht (betrifft ML-KEM/ML-DSA asymptotisch; kein klassischer Fortschritt).
    Fuer die genormten Parameter laut CIRG weit von praktisch ("galactic"), aber geringere asymptotische
    Reserve. Daher wird zusaetzlich zur Einstufung die mathematische Basis (Feld "basis") ausgewiesen
    und gitterbasierte PQC mit einem Hinweis (Feld "advisory") versehen; hashbasierte Signaturen
    (SLH-DSA, LMS/XMSS) und codebasierte KEMs (HQC, Classic McEliece) sind davon nicht betroffen.
    Quellen siehe docs/pqc-vertrauenslage.md.

Status:
  broken      klassisch gebrochen / veraltet (MD5, SHA-1-Signaturen, RC4, DES, 3DES, RSA<2048 ...)
  vulnerable  quantum-unsicher (Shor)
  legacy      klassisch schwach/veraltet, aber nicht akut gebrochen
  safe        quantum-resistent (ggf. nicht CNSA-2.0-konform, siehe Feld cnsa2)
  hybrid      PQ-Hybrid (klassisch + PQC kombiniert) -> quantum-resistent
  unknown     nicht einstufbar
"""
import re

STATUS_DE = {
    "broken": "klassisch gebrochen",
    "vulnerable": "quantum-unsicher",
    "legacy": "veraltet",
    "hybrid": "PQ-Hybrid (quantum-resistent)",
    "safe": "quantum-resistent",
    "unknown": "unbekannt",
}
STATUS_ORDER = ["broken", "vulnerable", "legacy", "unknown", "hybrid", "safe"]

# Mathematische Basis eines Verfahrens (Feld "basis")
BASIS_DE = {
    "lattice-module": "gitterbasiert (Modul-Gitter)",
    "lattice-ntru": "gitterbasiert (NTRU-Gitter)",
    "lattice-unstructured": "gitterbasiert (unstrukturiert)",
    "hash": "hashbasiert",
    "code": "codebasiert",
    "classical": "klassisch (Faktorisierung/dlog)",
    "symmetric": "symmetrisch/Hash",
}
LATTICE_STRUCTURED = ("lattice-module", "lattice-ntru")
PQ_BASES = ("lattice-module", "lattice-ntru", "lattice-unstructured", "hash", "code")

ADV_MODULE = ("Gitterbasiert (Modul-LWE/SIS): seit 2026-11 existiert ein theoretischer quasi-polynomieller "
              "Quantenangriff; fuer genormte Parameter derzeit weit von praktisch. Hoechste Stufe "
              "(ML-KEM-1024/ML-DSA-87), Hybride mit anderer mathematischer Basis und Krypto-Agilitaet einplanen")
ADV_NTRU = ("Gitterbasiert (NTRU): strukturiertes Gitter, Einfluss der Modul-Gitter-Ergebnisse von 2026-11 noch "
            "ungeklaert - beobachten, Krypto-Agilitaet einplanen")
ADV_HYBRID = ("Hybrid klassisch + Gitter: schuetzt gegen klassische Gitter-Fortschritte, gegen Quanten-"
              "angreifer traegt nur der Gitteranteil; Krypto-Agilitaet einplanen")
ADV_HASH = ("Hashbasiert: Sicherheit beruht nur auf der Hashfunktion, von den Gitter-Ergebnissen 2026-11 "
            "nicht betroffen - bevorzugt fuer langlebige Signaturen, Firmware und Vertrauensanker")
ADV_CODE = "Codebasiert: von den Gitter-Ergebnissen 2026-11 nicht betroffen - Alternative zu ML-KEM"

REC_KEM = ("ML-KEM (FIPS 203), moeglichst ML-KEM-1024, Uebergang hybrid: X25519MLKEM768 (TLS, OpenSSL >= 3.5) "
           "bzw. mlkem768x25519-sha256 (OpenSSH >= 9.9), krypto-agil umsetzen")
REC_SIG = ("ML-DSA (FIPS 204), moeglichst ML-DSA-87, langlebige Signaturen/Vertrauensanker: SLH-DSA (FIPS 205), "
           "Code-/Firmware-Signatur: LMS/XMSS (SP 800-208)")
REC_AES = "AES-256 (CNSA 2.0)"
REC_HASH = "SHA-384/SHA-512 oder SHA3-384/512 (CNSA 2.0)"
REC_NOW = "Sofort ersetzen - bereits klassisch unsicher"

CURVES = {
    "secp256r1": "P256", "prime256v1": "P256", "nistp256": "P256", "p-256": "P256", "p256": "P256",
    "secp384r1": "P384", "nistp384": "P384", "p-384": "P384", "p384": "P384",
    "secp521r1": "P521", "nistp521": "P521", "p-521": "P521", "p521": "P521",
    "secp224r1": "P224", "secp192r1": "P192", "prime192v1": "P192", "secp256k1": "secp256k1",
    "brainpoolp256r1": "brainpoolP256r1", "brainpoolp384r1": "brainpoolP384r1",
    "brainpoolp512r1": "brainpoolP512r1", "sm2": "SM2",
}
CURVE_RE = "(" + "|".join(sorted((re.escape(c) for c in CURVES), key=len, reverse=True)) + ")"


def _curve(s):
    m = re.search(CURVE_RE, s)
    return CURVES[m.group(1)] if m else ""


def _bits(s):
    m = re.search(r"(?<![0-9])(\d{3,5})(?:[ -]?bits?)?(?![0-9])", s)
    return int(m.group(1)) if m else None


def _r(name, primitive, status, level, rec, threat=None, cnsa2=None, family=None, bits=None, basis=None,
       advisory=None):
    if basis is None:
        basis = "classical" if threat == "Shor" or status == "vulnerable" else "symmetric"
    return {"name": name, "primitive": primitive, "status": status, "nist_level": level,
            "recommendation": rec, "threat": threat,
            "cnsa2": (status == "safe") if cnsa2 is None else cnsa2,
            "family": family or name.split("-")[0], "classical_bits": bits,
            "basis": basis, "advisory": advisory}


def classify(raw):
    """raw = beliebiger Bezeichner (OpenSSL-, OpenSSH-, TLS-, GnuTLS-, IANA-Notation)."""
    if not raw:
        return None
    s = str(raw).strip().lower().replace("_", "-")
    s = re.sub(r"@openssh\.com|@libssh\.org", "", s)

    # ------------------------------------- Datenbank-Passwortverfahren / Sonderbezeichner
    if re.search(r"scram-?sha-?256", s):
        return _r("SCRAM-SHA-256", "kdf", "safe", 1, "", cnsa2=False, family="SCRAM")
    if re.search(r"scram-?sha-?1(?!\d)", s):
        return _r("SCRAM-SHA-1", "kdf", "legacy", 0, "SCRAM-SHA-256", family="SCRAM")
    # Passwort-Speicherschemata in {SCHEMA}-Schreibweise (OpenLDAP userPassword/olcPasswordHash, Dovecot): ein
    # einzelner schneller Hash ist fuer Passwoerter ungeeignet (Offline-Raten); Klartext ist gebrochen (0011)
    m = re.match(r"^\{(cleartext|plain|clear)\}$", s)
    if m:
        return _r("{CLEARTEXT}", "kdf", "broken", 0, REC_NOW + "; yescrypt/Argon2id", family="cleartext")
    m = re.match(r"^\{(s?(?:sha1?|md5))\}$", s)
    if m:
        return _r("{%s}" % m.group(1).upper(), "kdf", "broken", 0, REC_NOW + "; yescrypt/Argon2id", family="fasthash")
    m = re.match(r"^\{(s?sha(?:256|384|512))\}$", s)
    if m:
        return _r("{%s}" % m.group(1).upper(), "kdf", "legacy", 0, "yescrypt/Argon2id", family="fasthash")
    if re.match(r"^\{?blf-?crypt\}?$", s):
        return _r("bcrypt", "kdf", "safe", 1, "", cnsa2=False, family="bcrypt")
    if re.search(r"mysql-?native-?password", s):
        return _r("MySQL-native-password (SHA-1)", "kdf", "broken", 0,
                  REC_NOW + "; caching_sha2_password (MySQL) bzw. ed25519/parsec (MariaDB)", family="SHA1")
    if re.search(r"caching-?sha2-?password|(?<![a-z])sha256-?password", s):
        return _r("caching_sha2_password", "kdf", "safe", 1, "", cnsa2=False, family="SHA2")
    if re.search(r"(?<![a-z])secretbox", s):
        return _r("XSalsa20-Poly1305", "ae", "safe", 5, "", cnsa2=False, family="Salsa20", bits=256)

    # ---------------------------------------------------------------- PQC / Hybrid
    hyb = [
        (r"x25519-?mlkem-?768|mlkem768-?x25519", "X25519+ML-KEM-768"),
        (r"secp256r1-?mlkem-?768|p256-?mlkem768", "ECDH-P256+ML-KEM-768"),
        (r"secp384r1-?mlkem-?1024|p384-?mlkem1024", "ECDH-P384+ML-KEM-1024"),
        (r"sntrup761-?x25519", "X25519+sNTRUP761"),
        (r"x25519-?kyber-?768|kyber768-?x25519", "X25519+Kyber768 (Draft)"),
    ]
    for rx, name in hyb:
        if re.search(rx, s):
            return _r(name, "kem", "hybrid", 3 if "1024" not in name else 5,
                      "Gut - Hybrid-Verfahren; langfristig ML-KEM-1024 (CNSA 2.0)",
                      cnsa2=False, family="Hybrid-KEM",
                      basis="lattice-ntru" if "ntru" in name.lower() else "lattice-module", advisory=ADV_HYBRID)
    m = re.search(r"ml-?kem-?(512|768|1024)|kyber-?(512|768|1024)", s)
    if m:
        p = m.group(1) or m.group(2)
        return _r("ML-KEM-" + p, "kem", "safe", {"512": 1, "768": 3, "1024": 5}[p],
                  "PQC-Standard FIPS 203" + ("" if p == "1024" else "; hoechste Stufe ML-KEM-1024 bevorzugen"),
                  cnsa2=(p == "1024"), family="ML-KEM", basis="lattice-module", advisory=ADV_MODULE)
    if re.search(r"\bml-?kem\b", s):
        return _r("ML-KEM", "kem", "safe", 3, "PQC-Standard FIPS 203; Parametersatz pruefen (ML-KEM-1024)",
                  cnsa2=False, family="ML-KEM", basis="lattice-module", advisory=ADV_MODULE)
    m = re.search(r"ml-?dsa-?(44|65|87)|dilithium-?([235])", s)
    if m:
        p = m.group(1) or {"2": "44", "3": "65", "5": "87"}[m.group(2)]
        return _r("ML-DSA-" + p, "signature", "safe", {"44": 2, "65": 3, "87": 5}[p],
                  "PQC-Standard FIPS 204" + ("" if p == "87" else "; hoechste Stufe ML-DSA-87 bevorzugen"),
                  cnsa2=(p == "87"), family="ML-DSA", basis="lattice-module", advisory=ADV_MODULE)
    if re.search(r"\bml-?dsa\b", s):
        return _r("ML-DSA", "signature", "safe", 3, "PQC-Standard FIPS 204; Parametersatz pruefen (ML-DSA-87)",
                  cnsa2=False, family="ML-DSA", basis="lattice-module", advisory=ADV_MODULE)
    if re.search(r"slh-?dsa|sphincs", s):
        return _r("SLH-DSA", "signature", "safe", 1, "PQC-Standard FIPS 205 (hashbasiert, nicht Teil von CNSA 2.0)",
                  cnsa2=False, family="SLH-DSA", basis="hash", advisory=ADV_HASH)
    if re.search(r"\b(lms|hss|xmss(mt)?)\b", s):
        return _r(re.search(r"lms|hss|xmss(mt)?", s).group(0).upper(), "signature", "safe", 3,
                  "Zustandsbehaftete hashbasierte Signatur (SP 800-208, CNSA 2.0 fuer Firmware/Software)",
                  basis="hash", advisory=ADV_HASH)
    if re.search(r"falcon|fn-?dsa", s):
        return _r("FN-DSA (Falcon)", "signature", "safe", 1, "PQC (FIPS 206, Entwurf; nicht Teil von CNSA 2.0)",
                  cnsa2=False, family="FN-DSA", basis="lattice-ntru", advisory=ADV_NTRU)
    if re.search(r"frodo", s):
        return _r("FrodoKEM", "kem", "safe", 1, "PQC-KEM auf unstrukturiertem Gitter (nicht NIST-standardisiert)",
                  cnsa2=False, family="FrodoKEM", basis="lattice-unstructured",
                  advisory="Unstrukturiertes Gitter (LWE): von den Modul-Gitter-Ergebnissen 2026-11 nicht betroffen")
    if re.search(r"sntrup|ntru-?prime|\bntru\b", s):
        return _r("NTRU", "kem", "safe", 1, "PQC-KEM (nicht NIST-standardisiert); ML-KEM-1024 bzw. Hybrid",
                  cnsa2=False, family="NTRU", basis="lattice-ntru", advisory=ADV_NTRU)
    m = re.search(r"\bhqc\b|\bbike\b|mceliece", s)
    if m:
        n = {"hqc": "HQC", "bike": "BIKE", "mceliece": "Classic-McEliece"}[m.group(0)]
        return _r(n, "kem", "safe", 1,
                  "Codebasierter PQC-KEM (HQC: 2025 von NIST als zweiter KEM ausgewaehlt, Norm in Arbeit; "
                  "nicht Teil von CNSA 2.0)", cnsa2=False, family=n, basis="code", advisory=ADV_CODE)

    # ------------------------------------------------- klassisch asymmetrisch (Shor)
    if re.search(r"ed25519", s):
        return _r("Ed25519", "signature", "vulnerable", 0, REC_SIG, "Shor", family="EdDSA", bits=128)
    if re.search(r"ed448", s):
        return _r("Ed448", "signature", "vulnerable", 0, REC_SIG, "Shor", family="EdDSA", bits=224)
    if re.search(r"x25519|curve25519", s):
        return _r("X25519", "key-agree", "vulnerable", 0, REC_KEM, "Shor", family="ECDH", bits=128)
    if re.search(r"x448|curve448", s):
        return _r("X448", "key-agree", "vulnerable", 0, REC_KEM, "Shor", family="ECDH", bits=224)
    if re.search(r"sk-ecdsa|ecdsa|ecdsa-with|id-ecpublickey|\bec\b|^ec[ -]|ecdsa-sha2", s) or \
            (re.search(CURVE_RE, s) and not re.search(r"ecdh", s)):
        c = _curve(s)
        if "ecdsa" in s or "with" in s:
            return _r("ECDSA" + ("-" + c if c else ""), "signature", "vulnerable", 0, REC_SIG, "Shor",
                      family="ECDSA")
        if c == "SM2":
            return _r("SM2", "signature", "vulnerable", 0, REC_SIG, "Shor", family="SM2")
        status = "broken" if c in ("P192",) else "vulnerable"
        return _r("EC" + ("-" + c if c else ""), "pke", status, 0, REC_SIG + " / " + REC_KEM, "Shor",
                  family="ECC")
    if re.search(r"ecdh", s):
        c = _curve(s)
        return _r("ECDH" + ("-" + c if c else ""), "key-agree", "vulnerable", 0, REC_KEM, "Shor",
                  family="ECDH")
    if re.search(r"diffie-hellman-group1-|\bdh-?(512|768|1024)\b|ffdhe-?1024|modp-?(768|1024)", s):
        return _r("DH-1024", "key-agree", "broken", 0, REC_NOW + "; " + REC_KEM, "Shor", family="DH")
    m = re.search(r"diffie-hellman-group(14|15|16|17|18|-exchange)|ffdhe-?(\d+)|modp-?(\d+)|"
                  r"(?:^|[^a-z])(dhe?|dh-?keyagreement|dhparam|diffie-?hellman)(?:[^a-z]|$)", s)
    if m or s in ("dh", "dhe", "kdhe", "kedh", "edh"):
        size = {"14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}.get(m.group(1) if m else "") \
            or (m and (m.group(2) or m.group(3)) and int(m.group(2) or m.group(3))) \
            or (None if "exchange" in s else _bits(re.sub(r"sha2?-?\d+", "", s)))
        if size and size < 2048:
            return _r("DH-%d" % size, "key-agree", "broken", 0, REC_NOW + "; " + REC_KEM, "Shor", family="DH")
        return _r("DH" + ("-%d" % size if size else ""), "key-agree", "vulnerable", 0, REC_KEM, "Shor",
                  family="DH")
    if re.search(r"(?<![a-z])(ssh-)?dss(?![a-z])|(?<![a-z])dsa(?![a-z])|dsaencryption|dsa-with", s):
        return _r("DSA", "signature", "broken", 0, REC_NOW + "; " + REC_SIG, "Shor", family="DSA")
    if re.search(r"rsa", s):
        mb = re.search(r"rsa(?:encryption)?[ _:-]?(\d{3,5})(?!\d)", re.sub(r"sha2-\d+|sha-?\d+(?:/\d+)?", "", s)) \
            or re.search(r"(\d{3,5})[ -]?bit", s)
        b = int(mb.group(1)) if mb and 512 <= int(mb.group(1)) <= 16384 else None
        is_sig = bool(re.search(r"with|sha|pss|sig|ssh-rsa|pkcs1|rsassa", s))
        prim = "signature" if is_sig else "pke"
        name = "RSA" + ("-%d" % b if b else "")
        if b and b < 2048:
            return _r(name, prim, "broken", 0, REC_NOW + "; " + (REC_SIG if is_sig else REC_KEM),
                      "Shor", family="RSA")
        if re.search(r"md5|sha1(?!\d)|sha-1", s):
            return _r(name + " (SHA-1/MD5)", "signature", "broken", 0, REC_NOW + "; " + REC_SIG,
                      "Shor", family="RSA")
        return _r(name, prim, "vulnerable", 0, REC_SIG if is_sig else REC_KEM + " / " + REC_SIG,
                  "Shor", family="RSA")
    if re.search(r"elgamal|elg\b", s):
        return _r("ElGamal", "pke", "vulnerable", 0, REC_KEM, "Shor", family="ElGamal")
    if re.search(r"gost", s):
        return _r("GOST", "signature", "vulnerable", 0, REC_SIG, "Shor", family="GOST")

    # ------------------------------------------------------------ AEAD / Stromchiffren
    if re.search(r"chacha20-?poly1305|chacha20", s):
        return _r("ChaCha20-Poly1305" if "poly" in s else "ChaCha20", "ae" if "poly" in s else "stream-cipher",
                  "safe", 5, "", cnsa2=False, family="ChaCha20", bits=256)
    if re.search(r"(?<![a-z])(rc4|arcfour)", s):
        return _r("RC4", "stream-cipher", "broken", 0, REC_NOW + "; " + REC_AES, family="RC4")
    if re.search(r"(?<![a-z])(salsa20|xsalsa20)", s):
        return _r("Salsa20", "stream-cipher", "safe", 5, "", cnsa2=False, family="Salsa20", bits=256)

    # ---------------------------------------------------------------- Blockchiffren
    m = re.search(r"(aes|camellia|aria)[ -]?(128|192|256)?[ -]?(gcm|ccm|ctr|cbc|xts|ocb|cfb\d*|ofb|ecb|wrap|siv|gcm-siv|cmac)?", s)
    if m and not re.search(r"cbc-mac", s):
        fam = m.group(1).upper() if m.group(1) != "camellia" else "Camellia"
        size = m.group(2)
        mode = (m.group(3) or "").upper()
        if not mode:
            mm = re.search(r"(gcm|ccm|ctr|cbc|xts|ocb|ecb)", s)
            mode = mm.group(1).upper() if mm else ""
        if mode == "XTS" and size == "256" and "aes-xts" in s:
            pass
        if not size:
            b = _bits(s)
            if b in (128, 192, 256):
                size = str(b)
            elif b in (512, 384) and mode == "XTS":
                size = str(b // 2)
        name = fam + ("-" + size if size else "") + ("-" + mode if mode else "")
        prim = "ae" if mode in ("GCM", "CCM", "OCB", "SIV", "GCM-SIV") else "block-cipher"
        if mode == "ECB":
            return _r(name, prim, "legacy", 1, "ECB-Modus vermeiden (keine Semantische Sicherheit); "
                      + REC_AES + "-GCM", family=fam)
        if size == "256":
            return _r(name, prim, "safe", 5, "", cnsa2=(fam == "AES"), family=fam, bits=256)
        if size == "192":
            return _r(name, prim, "safe", 3, REC_AES, cnsa2=False, family=fam, bits=192)
        if size == "128":
            return _r(name, prim, "safe", 1, REC_AES + " (Grover: effektiv 64 Bit)", "Grover",
                      cnsa2=False, family=fam, bits=128)
        return _r(name, prim, "safe", 1, "Schluessellaenge pruefen; " + REC_AES, "Grover", cnsa2=False,
                  family=fam)
    if re.search(r"3des|des-?cbc3|des-?ede3?|tripledes|des3|triple-?des", s):
        return _r("3DES", "block-cipher", "broken", 0, REC_NOW + "; " + REC_AES, family="3DES", bits=112)
    if re.search(r"(?<![a-z0-9])des(-cbc|-ecb|-cfb|-ofb)?(?![a-z0-9])", s):
        return _r("DES", "block-cipher", "broken", 0, REC_NOW + "; " + REC_AES, family="DES", bits=56)
    for rx, n in ((r"blowfish|(?<![a-z])bf-", "Blowfish"), (r"cast5|cast-?128", "CAST5"),
                  (r"(?<![a-z])idea", "IDEA"), (r"(?<![a-z])rc2", "RC2"), (r"(?<![a-z])seed", "SEED")):
        if re.search(rx, s):
            return _r(n, "block-cipher", "legacy" if n != "RC2" else "broken", 0,
                      "64-Bit-Block/veraltet; " + REC_AES, family=n)
    if re.search(r"twofish|serpent", s):
        n = "Twofish" if "two" in s else "Serpent"
        return _r(n, "block-cipher", "safe", 1, REC_AES, cnsa2=False, family=n)
    if re.search(r"(?<![a-z])sm4", s):
        return _r("SM4", "block-cipher", "safe", 1, REC_AES, cnsa2=False, family="SM4", bits=128)

    # ------------------------------------------------------------------- MAC
    if re.search(r"umac-?64", s):
        return _r("UMAC-64", "mac", "legacy", 0, "UMAC-128 oder HMAC-SHA2-512", family="UMAC")
    if re.search(r"umac-?128", s):
        return _r("UMAC-128", "mac", "safe", 1, "", cnsa2=False, family="UMAC")
    if re.search(r"hmac-?(md5|sha1(?!\d)|sha-1|ripemd)", s):
        return _r("HMAC-" + re.search(r"md5|sha-?1|ripemd", s).group(0).upper().replace("-", ""), "mac",
                  "legacy", 0, "HMAC-SHA2-256/512", family="HMAC")
    m = re.search(r"hmac-?(sha2-|sha-?)?(224|256|384|512)", s)
    if m:
        return _r("HMAC-SHA%s" % m.group(2), "mac", "safe", 5 if m.group(2) in ("384", "512") else 2, "",
                  cnsa2=m.group(2) in ("384", "512"), family="HMAC")
    if re.search(r"poly1305", s):
        return _r("Poly1305", "mac", "safe", 5, "", cnsa2=False, family="Poly1305")
    if re.search(r"gmac|cmac|kmac", s):
        return _r(re.search(r"gmac|cmac|kmac", s).group(0).upper(), "mac", "safe", 1, "", cnsa2=False)

    # ---------------------------------------------- Passwort-Hashes / KDF
    for rx, n, st in ((r"yescrypt|^\$y\$", "yescrypt", "safe"), (r"argon2", "Argon2", "safe"),
                      (r"scrypt", "scrypt", "safe"), (r"bcrypt|^\$2[aby]\$", "bcrypt", "safe"),
                      (r"sha512-?crypt|^\$6\$", "sha512crypt", "safe"),
                      (r"sha256-?crypt|^\$5\$", "sha256crypt", "safe"),
                      (r"md5-?crypt|^\$1\$", "md5crypt", "broken"), (r"des-?crypt", "descrypt", "broken"),
                      (r"pbkdf2", "PBKDF2", "safe"), (r"hkdf", "HKDF", "safe"),
                      (r"tls1-?prf|tls13-?kdf", "TLS-PRF", "safe")):
        if re.search(rx, s):
            return _r(n, "kdf", st, 0 if st == "broken" else 1,
                      REC_NOW + "; yescrypt/Argon2id" if st == "broken" else "", cnsa2=False, family=n)

    # ------------------------------------------------------------------ Hashes
    if re.search(r"(?<![a-z])md[245](?![0-9])", s):
        return _r(re.search(r"md[245]", s).group(0).upper(), "hash", "broken", 0, REC_NOW + "; " + REC_HASH)
    m = re.search(r"sha3-?(224|256|384|512)|shake-?(128|256)", s)
    if m:
        if m.group(1):
            n = m.group(1)
            return _r("SHA3-" + n, "hash", "safe", 5 if n in ("384", "512") else 2,
                      "" if n in ("384", "512") else REC_HASH, cnsa2=n in ("384", "512"), family="SHA3")
        return _r("SHAKE" + m.group(2), "xof", "safe", 2, "", cnsa2=False, family="SHA3")
    m = re.search(r"sha-?2?-?(224|256|384|512)(?:/(224|256))?|sha2-(224|256|384|512)", s)
    if m:
        n = m.group(1) or m.group(3)
        if m.group(2):
            n = "512/" + m.group(2)
        strong = n in ("384", "512")
        return _r("SHA-" + n, "hash", "safe", 5 if strong else 2, "" if strong else REC_HASH,
                  "Grover" if not strong else None, cnsa2=strong, family="SHA2")
    if re.search(r"sha-?1(?!\d)|(?<![a-z])sha(?![a-z0-9-])", s):
        return _r("SHA-1", "hash", "broken", 0, REC_NOW + " (Kollisionen praktisch); " + REC_HASH,
                  family="SHA1")
    if re.search(r"ripemd", s):
        return _r("RIPEMD-160", "hash", "legacy", 0, REC_HASH, family="RIPEMD")
    if re.search(r"blake2|blake3", s):
        return _r(re.search(r"blake[23]\w*", s).group(0).upper(), "hash", "safe", 2, "", cnsa2=False,
                  family="BLAKE")
    if re.search(r"keccak|(?<![a-z])sha-?3(?![0-9-])", s):
        return _r("SHA3/Keccak", "hash", "safe", 2, "", cnsa2=False, family="SHA3")
    if re.search(r"(?<![a-z])sm3", s):
        return _r("SM3", "hash", "safe", 2, REC_HASH, cnsa2=False, family="SM3")
    if re.search(r"whirlpool|streebog", s):
        return _r(re.search(r"whirlpool|streebog", s).group(0).capitalize(), "hash", "safe", 2, "",
                  cnsa2=False)
    if re.search(r"drbg", s):
        return _r("DRBG", "drbg", "safe", 1, "", cnsa2=False)
    return None


def split_suite(suite):
    """Zerlegt eine TLS-Ciphersuite / SSH-Bezeichnung in Einzelverfahren (Rohnamen)."""
    s = suite.upper().replace("_", "-")
    parts = []
    if s.startswith("TLS-") and "-WITH-" not in s:          # TLS 1.3: TLS_AES_256_GCM_SHA384
        body = s[4:]
        m = re.match(r"(.*?)-(SHA\d+)$", body)
        if m:
            parts += [m.group(1), m.group(2)]
        return parts
    if "-WITH-" in s:                                     # IANA: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        kx, enc = s.split("-WITH-", 1)
        kx = kx.replace("TLS-", "")
        for k in kx.split("-"):
            parts.append({"ECDHE": "ECDH", "DHE": "DH", "PSK": "", "ANON": ""}.get(k, k))
        m = re.match(r"(.*?)-(SHA\d*|MD5)$", enc)
        if m:
            parts += [m.group(1), "HMAC-SHA1" if m.group(2) == "SHA" else m.group(2)]
        else:
            parts.append(enc)
        return [p for p in parts if p]
    # OpenSSL-Notation: ECDHE-RSA-AES128-GCM-SHA256
    toks = s.split("-")
    i = 0
    if toks and toks[0] in ("ECDHE", "DHE", "EDH", "ECDH", "DH", "ADH", "AECDH", "PSK", "RSA", "SRP"):
        kx = toks[0]
        parts.append({"ECDHE": "ECDH", "AECDH": "ECDH", "DHE": "DH", "EDH": "DH", "ADH": "DH"}.get(kx, kx))
        i = 1
        if len(toks) > 1 and toks[1] in ("RSA", "ECDSA", "DSS", "PSK"):
            parts.append(toks[1] + "-sig" if toks[1] != "PSK" else "")
            i = 2
    else:
        parts.append("RSA")      # Ciphersuite ohne kx-Praefix = RSA-Schluesseltransport
    rest = toks[i:]
    if rest and re.match(r"SHA\d*$|MD5$", rest[-1]):
        parts.append("HMAC-SHA1" if rest[-1] == "SHA" else rest[-1])
        rest = rest[:-1]
    if rest:
        parts.append("-".join(rest))
    return [p for p in parts if p]


def worst(statuses):
    for s in STATUS_ORDER:
        if s in statuses:
            return s
    return "unknown"
