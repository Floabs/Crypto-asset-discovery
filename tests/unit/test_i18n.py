"""Change 0005-report-i18n: --lang, English catalogue, language-neutral CBOM/summary, report structure parity."""
import ast
import csv
import datetime
import json
import os
import re
import subprocess
import sys
import types

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import pytest  # noqa: E402

from conftest import ROOT, need  # noqa: E402
from pqcinv import classify as classify_mod  # noqa: E402
from pqcinv import output  # noqa: E402
from pqcinv.classify import classify  # noqa: E402
from pqcinv.core import Inventory  # noqa: E402
from pqcinv.i18n import EN, LANGS, NEUTRAL, SEPARATORS, UI, Translator  # noqa: E402

PKG = os.path.join(ROOT, "pqcinv")
ALL = dict(UI, **EN)

# Words that only occur in German text of this tool (ASCII transliterations included). Used to prove that an English
# report contains no German left-overs.
GERMAN = re.compile(r"\b(nicht|und|oder|fuer|ueber|Schluessel\w*|Verfahren|Fundstelle\w*|keine?|bereits|gefunden|"
                    r"Empfehlung|veraltet\w*|unsicher\w*|pruefen|ersetzen|bzw|aktiviert|Benutzer\w*|vorhanden|lesbar|"
                    r"gespeichert|abgelaufen|gueltig|eingebettet\w*|Dienst\w*|Zertifikat\w*|Einstufung|Hinweis\w*|"
                    r"Regeln|Zusammenfassung|Bibliothek\w*|Paket\w*|Pfad|Zeichen|Konto|Stand|ja|nein|gesamt|davon|"
                    r"weitere|Werkzeug\w*|Prioritaet\w*|kritisch|hoch|mittel|niedrig|gebrochen\w*)\b")


# ------------------------------------------------------------------------------------------------ Translator
def test_german_is_identity():
    t = Translator("de")
    assert t("Wert") == "Wert" and t.text("abgelaufen") == "abgelaufen" and not t.missing


def test_exact_template_compound_and_fallback():
    t = Translator("en")
    assert t("Wert") == "Value"
    assert t("%d Zertifikate gesamt, davon %d in CA-Stores (Vertrauensanker) und %d sonstige.\n", 3, 2, 1) == \
        "3 certificates in total: 2 in CA stores (trust anchors), 1 other(s).\n"
    # template; the captured value is a path and passes through unchanged
    assert t.text("WireGuard-Konfiguration /etc/wireguard/wg0.conf nicht lesbar (Root noetig)") == \
        "WireGuard configuration /etc/wireguard/wg0.conf not readable (root needed)"
    # template whose captured value is itself a message id
    assert t.text("OpenPGP-Hauptschluessel") == "OpenPGP primary key"
    # compound recommendation as built by the classifier
    assert t.text(classify("md5")["recommendation"]) == \
        "Replace immediately - already classically insecure; SHA-384/SHA-512 or SHA3-384/512 (CNSA 2.0)"
    # host values are never touched
    for v in ("/etc/ssl/private/x.key", "RSA-2048 user@host", "nginx", "CN=Beispiel GmbH"):
        assert t.text(v) == v
    assert not t.missing


def test_unknown_text_falls_back_to_german():
    t = Translator("en")
    assert t.text("Ganz neuer Hinweis ohne Uebersetzung") == "Ganz neuer Hinweis ohne Uebersetzung"
    assert t("Eigener Text ohne Uebersetzung") == "Eigener Text ohne Uebersetzung"
    assert "Eigener Text ohne Uebersetzung" in t.missing
    # a compound text is translated only when every piece is known
    assert t.text("abgelaufen; Neuigkeit") == "abgelaufen; Neuigkeit"
    assert t.text("abgelaufen; RSA < 2048 Bit") == "expired; RSA < 2048 bits"
    assert t.text("md5crypt: 1 Konto(en), yescrypt: 2 Konto(en)") == "md5crypt: 1 account(s), yescrypt: 2 account(s)"


@pytest.mark.parametrize("value", [
    "CN=x, ja", "CN=nein; quantum-resistent", "keine; veraltet.key", "CN=foo, Standard", "Datei, Pfad"])
def test_host_values_containing_message_ids_are_not_rewritten(value):
    assert Translator("en").text(value) == value


def test_template_captures_are_host_data():
    t = Translator("en")
    assert t.text("Modul keys fehlgeschlagen: [Errno 2] Datei, Pfad") == "Module keys failed: [Errno 2] Datei, Pfad"
    assert t.text("Benutzer keine") == "user keine"
    assert t.text("neinSuper...(23 Zeichen)".replace("Super", "")) == "nein...(23 characters)"


def test_identifiers_not_translated_in_report_and_csv(tmp_path):
    ctx = _ctx("en")
    ctx.inv.add("certificate", "CN=x, ja", path="/srv/ja.pem", subject="CN=x, ja", issuer="CN=x", key_algorithm="RSA-2048",
                signature_algorithm="sha256WithRSAEncryption", fingerprint_sha256="ff", status="vulnerable",
                algorithms=["RSA-2048"])
    ctx.inv.add("private-key", "keine; veraltet.key", path="/srv/keine; veraltet.key", key_algorithm="RSA-2048",
                status="vulnerable", algorithms=["RSA-2048"])
    output.prioritize(ctx)
    p = tmp_path / "f.csv"
    output.write_csv(ctx, str(p))
    names = {r[3] for r in csv.reader(p.open(encoding="utf-8"), delimiter=";")}
    assert {"CN=x, ja", "keine; veraltet.key"} <= names
    assert "OpenSSL system policy" in names                    # scanner-composed names are translated
    rep = output.build_report(ctx, "c.json")
    assert "CN=x, ja" in rep and "CN=x, yes" not in rep


def test_csv_priority_cell_empty_without_priority(tmp_path):
    ctx = _ctx("en")
    ctx.inv.assets[0]["priority"] = None
    p = tmp_path / "f.csv"
    output.write_csv(ctx, str(p))
    rows = list(csv.reader(p.open(encoding="utf-8"), delimiter=";"))
    assert [r[0] for r in rows if r[3] == ctx.inv.assets[0]["name"]] == [""]


def test_secret_hint_keeps_redaction():
    from pqcinv.scanners.secrets import redact
    h = redact("ghp_" + "a1B2c3D4e5" * 4)
    assert Translator("en").text(h) == "ghp_...(44 characters)"
    assert "a1B2" not in Translator("en").text(h)[4:]


def test_unsupported_language_rejected():
    with pytest.raises(ValueError):
        Translator("fr")
    assert LANGS == ("de", "en")


def test_catalogue_has_no_duplicate_ids():
    tree = ast.parse(open(os.path.join(PKG, "i18n.py"), encoding="utf-8").read())
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            keys = [k.value for k in node.keys if isinstance(k, ast.Constant)]
            assert len(keys) == len(set(keys)), sorted({k for k in keys if keys.count(k) > 1})
    assert not set(EN) & set(UI), sorted(set(EN) & set(UI))


def test_placeholders_match():
    for k, v in ALL.items():
        assert re.findall(r"%[sd]", k) == re.findall(r"%[sd]", v), k


# ------------------------------------------------------------------------------------------------ coverage
KW = {"purpose", "role", "details", "detail", "protection", "service", "flags", "rule"}
# variables whose string values reach the report, per file ("*" = every file)
VARS = {"*": {"flags", "purpose", "PATH_HINTS", "CRYPTO_LIBS", "RULES"}, "software.py": {"kind", "_SIGS"},
        "keys.py": {"prot", "role"}, "output.py": {"why"}}


def _tmpl(n):
    """String template(s) an expression can produce: constants, % formats, + concatenation, if/else, containers."""
    if isinstance(n, ast.Constant) and isinstance(n.value, str):
        return [n.value]
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mod):
        right = n.right.elts if isinstance(n.right, ast.Tuple) else [n.right]
        return _tmpl(n.left) + [s for r in right for s in _tmpl(r)]
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
        left, right = _tmpl(n.left), _tmpl(n.right)
        if not left and not right:
            return []
        return [a + b for a in (left[:1] or ["%s"]) for b in (right[:1] or ["%s"])]
    if isinstance(n, ast.IfExp):
        return _tmpl(n.body) + _tmpl(n.orelse)
    if isinstance(n, ast.BoolOp):
        return [s for v in n.values for s in _tmpl(v)]
    if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get" and \
            isinstance(n.func.value, ast.Dict):                     # {...}.get(key, "default")
        return _tmpl(n.func.value) + [s for a in n.args[1:] for s in _tmpl(a)]
    if isinstance(n, (ast.List, ast.Tuple)):
        return [s for e in n.elts for s in _tmpl(e)]
    if isinstance(n, ast.Dict):
        return [s for e in n.values for s in _tmpl(e)]
    return []


def user_facing_literals():
    """Every German text the code can place in report.md, findings.csv or on the console, with its file."""
    found = {}
    for dp, _, files in os.walk(PKG):
        for f in files:
            if not f.endswith(".py") or f == "i18n.py":
                continue
            path = os.path.join(dp, f)
            rel = os.path.relpath(path, ROOT)
            tree = ast.parse(open(path, encoding="utf-8").read())
            hits, ui_hits = [], []
            for n in ast.walk(tree):
                if isinstance(n, ast.Call):
                    name = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
                    if name in ("note", "log", "tr") and n.args:
                        hits += _tmpl(n.args[0])
                    if name == "t" and n.args and f in ("output.py", "cli.py", "sarif.py", "html_report.py", "merge.py", "sshrun.py"):
                        ui_hits += _tmpl(n.args[0])
                    if name in ("_add_flags", "_set_broken") and len(n.args) >= 2:
                        hits += _tmpl(n.args[1])
                    if name in ("append", "insert") and isinstance(n.func, ast.Attribute) and n.args:
                        v = n.func.value
                        tgt = getattr(v, "id", None) or (isinstance(v, ast.Subscript) and getattr(v.slice, "value", None))
                        if isinstance(tgt, str) and tgt.endswith("flags"):
                            hits += _tmpl(n.args[-1])
                    if name in ("_proto", "add", "_cfg") and len(n.args) >= 2:
                        hits += _tmpl(n.args[1])
                    hits += [s for k in n.keywords if k.arg in KW for s in _tmpl(k.value)]
                elif isinstance(n, ast.Dict):
                    hits += [s for k, v in zip(n.keys, n.values) if isinstance(k, ast.Constant) and k.value in KW
                             for s in _tmpl(v)]
                elif isinstance(n, ast.Assign):
                    names = set()
                    for tg in n.targets:
                        for x in (tg.elts if isinstance(tg, ast.Tuple) else [tg]):
                            names.add(getattr(x, "id", None) or (isinstance(x, ast.Subscript) and
                                                                 getattr(x.slice, "value", None)))
                    tools_item = any(isinstance(x, ast.Subscript) and getattr(x.value, "id", "") == "tools"
                                     for tg in n.targets for x in [tg])
                    if names & {"secret_tool", "package_db"} or tools_item:
                        hits += _tmpl(n.value)
                    wanted = VARS["*"] | VARS.get(f, set())
                    if names & wanted or any(isinstance(x, str) and x.startswith(("WHY_", "ADV_", "REC_"))
                                             for x in names):
                        if "_SIGS" in names:                            # constant labels shown in the report
                            hits += [k.value for k in n.value.keys]
                        elif names & {"PATH_HINTS", "CRYPTO_LIBS", "RULES"}:
                            idx = {"PATH_HINTS": (1, 2), "CRYPTO_LIBS": (1,), "RULES": (0,)}[
                                (names & {"PATH_HINTS", "CRYPTO_LIBS", "RULES"}).pop()]
                            hits += [s for e in n.value.elts for i in idx for s in _tmpl(e.elts[i])]
                        else:
                            hits += _tmpl(n.value)
                elif isinstance(n, ast.FunctionDef) and n.name in ("redact", "hint", "_tls_flags"):   # purpose/user/hint helpers
                    hits += [s for r in ast.walk(n) if isinstance(r, ast.Return) for s in _tmpl(r.value)]
            for s in hits:
                found.setdefault(s, rel)
            for s in ui_hits:
                found.setdefault(s, rel + " (own text)")
    # status, basis and priority labels and the report's basis legend
    for d in (classify_mod.STATUS_DE, classify_mod.BASIS_DE, output.PRIO_DE):
        for v in d.values():
            found.setdefault(v, "label")
    for v in output.BASIS_NOTE.values():           # rendered with t(BASIS_NOTE[b])
        found.setdefault(v, "pqcinv/output.py (own text)")
    return found


def _classifier_corpus():
    names = """rsa rsa1024 rsa2048 rsa4096 RSA-PSS sha1WithRSAEncryption md5WithRSAEncryption dsa dh dh1024 dh2048
    ffdhe2048 ecdsa ecdsa-sha2-nistp256 ecdh-sha2-nistp384 prime256v1 secp384r1 secp256k1 brainpoolP256r1 sm2 ed25519
    ed448 x25519 x448 curve25519-sha256 elgamal gost2012_256 mlkem512 mlkem768 mlkem1024 ML-KEM kyber768 ml-dsa-44
    ml-dsa-65 ML-DSA-87 ML-DSA slh-dsa-sha2-128s lms hss xmss xmssmt falcon-512 FrodoKEM-976-AES sntrup761 ntru hqc-256
    bike Classic-McEliece-6688128 X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 mlkem768x25519-sha256
    sntrup761x25519-sha512 x25519-kyber-768 chacha20-poly1305 chacha20 rc4 salsa20 aes-128-ecb aes-256-gcm aes-192-cbc
    aes-128-cbc aes aes256-ctr camellia-256-cbc aria-128-gcm 3des des-cbc3-sha des blowfish cast5 idea rc2 seed twofish
    serpent sm4 umac-64 umac-128 hmac-md5 hmac-sha1 hmac-sha2-256 hmac-sha2-512 poly1305 gmac cmac kmac yescrypt argon2
    scrypt bcrypt sha512crypt sha256crypt md5crypt descrypt pbkdf2 hkdf tls1-prf md4 md5 sha3-256 sha3-512 shake128
    sha224 sha256 sha384 sha512 sha1 ripemd160 blake2b blake3 keccak sm3 whirlpool streebog drbg scram-sha-256 scram-sha-1
    mysql_native_password caching_sha2_password secretbox""".split()
    out = [c for c in (classify(n) for n in names) if c]
    assert len(out) > 100
    return out


def classifier_texts():
    texts = set()
    for c in _classifier_corpus():
        for k in ("recommendation", "advisory"):
            if c.get(k):
                texts.add(c[k])
    return texts


def test_every_user_facing_literal_has_an_english_entry():
    # texts from scanners/classifier must be in EN (Translator.text only looks there); own texts may be in UI
    missing = {s: f for s, f in user_facing_literals().items() if s not in NEUTRAL and
               s not in (ALL if f.endswith("(own text)") else EN)}
    assert not missing, "German text without English translation (add it to pqcinv/i18n.py EN/UI, or to NEUTRAL if " \
                        "it is the same in English):\n" + "\n".join("%s: %r" % (f, s) for s, f in sorted(missing.items(), key=lambda kv: kv[1]))


def test_every_classifier_text_translates_completely():
    t = Translator("en")
    for s in classifier_texts():
        out = t.text(s)
        assert out != s or s in NEUTRAL, s
    assert not t.missing, sorted(t.missing)


def _all_string_constants():
    out = set()
    for dp, _, files in os.walk(PKG):
        for f in files:
            if f.endswith(".py") and f != "i18n.py":
                tree = ast.parse(open(os.path.join(dp, f), encoding="utf-8").read())
                out |= {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    return out


def test_no_stale_catalogue_entries():
    known = set(user_facing_literals()) | classifier_texts() | _all_string_constants()
    for s in list(known):
        for sep in SEPARATORS:
            known.update(s.split(sep))
    # composed at runtime from two message ids (kerberos details: "enctypes: %s%s" % ("Standard", "..."))
    known |= {"%s: %d Konto(en)", "Schreib-Provider %s, Schluessel %d Bit; weitere: %s",
              "Schluesselaustausch: Go-Standard der etcd-Version %s - per Live-Handshake (Port 2379) bestaetigen"}
    stale = sorted(k for k in ALL if k not in known)
    assert not stale, "catalogue entries that no code produces any more: %r" % stale


# ------------------------------------------------------------------------------------------------ report
def _ctx(lang):
    from pqcinv.i18n import Translator as T
    inv = Inventory()
    inv.system.update(hostname="h", os_pretty="Debian 13", kernel="6.1", machine="x86_64", tools={"gitleaks": "installiert"},
                      secret_tool="gitleaks + eingebaute Regeln", openssh_supported=["mlkem768x25519-sha256"],
                      crypto_policy="DEFAULT", elf_scanned=7)
    f = {"owner": "root", "group": "root", "mode": "-rw-r--r--", "world_readable": True}
    inv.add("private-key", "weak.key", path="/srv/weak.key", key_algorithm="RSA-1024", key_bits=1024, format="PEM",
            status="broken", flags=["privater Schluessel weltlesbar!", "unverschluesselt gespeichert", "RSA < 2048 Bit"],
            algorithms=["RSA-1024"], file=f, purpose="SSH-Host-Schluessel", used_by=["sshd (OpenSSH-Server)"])
    inv.add("certificate", "CN=home", path="/home/anna/c.pem", subject="CN=home", issuer="CN=home",
            key_algorithm="RSA-2048", signature_algorithm="sha256WithRSAEncryption", fingerprint_sha256="ef",
            status="vulnerable", algorithms=["RSA-2048"], purpose="Benutzermaterial", used_by=["Benutzer anna"])
    inv.add("public-key", "OpenPGP 1 x", path="/etc/apt/keyring.gpg", key_algorithm="RSA-4096", key_bits=4096,
            format="OpenPGP", role="OpenPGP-%s" % "Hauptschluessel", status="vulnerable", algorithms=["RSA-4096"])
    inv.add("private-key", "x", path="/srv/enc.key", key_algorithm="verschluesselt (Typ ohne Passwort nicht lesbar)",
            format="PEM", status="unknown", algorithms=[], file=f)
    inv.add("certificate", "CN=x", path="/srv/c.pem", subject="CN=x", issuer="CN=x", not_after="2040-01-01",
            key_algorithm="RSA-2048", signature_algorithm="sha256WithRSAEncryption", fingerprint_sha256="ab",
            status="vulnerable", flags=["gueltig ueber 2030 hinaus (CNSA-2.0-Frist)", "abgelaufen"],
            algorithms=["RSA-2048"], self_signed=True, used_by=["nginx (/etc/nginx/nginx.conf)"])
    inv.add("certificate", "CN=ca", path="/etc/ssl/certs/ca.pem", subject="CN=ca", issuer="CN=ca", key_algorithm="ML-DSA-65",
            signature_algorithm="ML-DSA-65", fingerprint_sha256="cd", ca_store=True, status="safe", algorithms=["ML-DSA-65"])
    inv.add("protocol", "TLS-Dienst 0.0.0.0:443", protocol="tls", service="nginx", exposed=True, kex=["X25519"],
            kex_status="vulnerable", status="vulnerable", algorithms=["X25519", "RC4", "mlkem768"],
            flags=["kein PQ-/Hybrid-Schluesselaustausch angeboten (Harvest-now-decrypt-later)",
                   "klassisch gebrochene Verfahren aktiviert: RC4"], extra={"source": "Live-Handshake"})
    inv.add("protocol", "OpenSSL-Systemrichtlinie", protocol="tls", service="alle OpenSSL-Anwendungen", status="unknown",
            algorithms=[])
    inv.add("config", "Passwort-Hashes (/etc/shadow)", path="/etc/shadow", protocol="password-hash", service="PAM/login",
            details="md5crypt: 1 Konto(en), yescrypt: 2 Konto(en)", status="broken", algorithms=["md5crypt", "yescrypt"])
    inv.add("config", "Kerberos (krb5.conf)", path="/etc/krb5.conf", protocol="kerberos", service="Kerberos",
            details="enctypes: Standard; allow_weak_crypto=true!", status="broken", algorithms=[])
    inv.add("keystore", "cacerts", path="/etc/ssl/certs/java/cacerts", format="JKS", protection="Standardpasswort/leer",
            details="%d private Schluessel, %d vertrauenswuerdige Zertifikate" % (0, 3), status="vulnerable",
            algorithms=["RSA-2048"])
    inv.add("binary", "app", path="/usr/bin/app", detail="eigene/statische Krypto-Implementierung (Kandidat)",
            constants=["AES (T-Tabelle)", "Ed25519 (Kurvenparameter d)"], linked=["libxcrypt (Passwort-Hashing)"], status="safe", algorithms=["AES-128"])
    inv.add("secret", "Passwort-Zuweisung", path="/srv/.env", line=1, rule="Passwort-Zuweisung",
            hint="abcd...(12 Zeichen)", file=f)
    inv.algo("ML-KEM-768", where="/usr/lib/liboqs.so", source="library")
    inv.lib("libxcrypt (Passwort-Hashing)", paths={"/lib/libcrypt.so.1"}, algorithms={"yescrypt"})
    inv.lib("liboqs (Open Quantum Safe)", paths={"/usr/lib/liboqs.so"}, algorithms={"mlkem768", "slh-dsa-sha2-128s"})
    ctx = types.SimpleNamespace(inv=inv, started=datetime.datetime(2026, 12, 3, tzinfo=datetime.timezone.utc),
                                is_root=False, tr=T(lang),
                                notes=["Ohne Root sind nur eigene Prozesse in /proc sichtbar",
                                       "WireGuard-Konfiguration /etc/wireguard/wg0.conf nicht lesbar (Root noetig)",
                                       "Teilscan scan_vpn fehlgeschlagen: boom"])
    output.prioritize(ctx)
    return ctx


def _render(lang):
    ctx = _ctx(lang)
    rep = output.build_report(ctx, "cbom.cdx.json")
    rep = re.sub(r"\| (Dauer|Duration) \| \d+ s \|", "| D | 0 s |", rep)
    return ctx, rep


def test_report_structure_is_identical_in_every_language():
    _, de = _render("de")
    _, en = _render("en")
    dl, el = de.splitlines(), en.splitlines()
    assert len(dl) == len(el)
    for a, b in zip(dl, el):
        assert a.count(" | ") - a.count("\\|") == b.count(" | ") - b.count("\\|"), (a, b)
        assert a.startswith("#") == b.startswith("#") and a.startswith("|") == b.startswith("|")


def test_english_report_has_no_german_left():
    ctx, en = _render("en")
    assert not ctx.tr.missing, sorted(ctx.tr.missing)
    # remove values from the fixture itself that are allowed to stay (exception text from a scanner)
    leftovers = sorted({m.group(0) for m in GERMAN.finditer(en)})
    assert not leftovers, leftovers
    for s in ("## 2. Migration priorities", "private key readable by all users", "P1 critical",
              "key exchange without PQC on a reachable service", "Without root only own processes",
              "md5crypt: 1 account(s), yescrypt: 2 account(s)", "enctypes: default; allow_weak_crypto=true!",
              "0 private keys, 3 trusted certificates", "OpenPGP primary key", "abcd...(12 characters)",
              "libxcrypt (password hashing)", "/etc/wireguard/wg0.conf not readable", "Partial scan scan_vpn failed: boom",
              "classically broken algorithms enabled: RC4", "encrypted (type not readable without password)",
              "Details (German): `docs/pqc-vertrauenslage.md`", "| user anna |", "AES (T-table), Ed25519 (curve parameter d)"):
        assert s in en, s


def test_untranslated_note_appears_in_german_in_english_report():
    ctx = _ctx("en")
    ctx.notes.append("Ein ganz neuer Hinweis ohne Uebersetzung")
    rep = output.build_report(ctx, "c.json")
    assert "- Ein ganz neuer Hinweis ohne Uebersetzung" in rep and "## 10. Methodology" in rep


def test_german_report_is_the_source_text():
    ctx, de = _render("de")
    assert "## 2. Migrationsprioritaeten" in de and "privater Schluessel fuer alle Benutzer lesbar" in de
    assert "Ohne Root sind nur eigene Prozesse in /proc sichtbar" in de and not ctx.tr.missing


def test_cbom_and_summary_are_language_neutral():
    a, b = _ctx("de"), _ctx("en")
    ba, bb = output.build_cbom(a), output.build_cbom(b)
    for bom in (ba, bb):
        bom.pop("serialNumber")
    assert json.dumps(ba, sort_keys=True, default=sorted) == json.dumps(bb, sort_keys=True, default=sorted)
    assert output.summary(a) == output.summary(b)
    # the machine-readable priority reason stays the German message id
    assert any(p["value"] == "privater Schluessel fuer alle Benutzer lesbar"
               for c in bb["components"] for p in c.get("properties", []))


def test_csv_values_follow_language_and_columns_do_not(tmp_path):
    rows = {}
    for lang in LANGS:
        p = tmp_path / ("%s.csv" % lang)
        output.write_csv(_ctx(lang), str(p))
        rows[lang] = list(csv.reader(p.open(encoding="utf-8"), delimiter=";"))
    assert rows["de"][0] == rows["en"][0]
    assert len(rows["de"]) == len(rows["en"])
    de = next(r for r in rows["de"] if r[3] == "weak.key")
    en = next(r for r in rows["en"] if r[3] == "weak.key")
    assert de[0] == "P1 kritisch" and en[0] == "P1 critical"
    assert en[1] == "classically broken"
    assert en[12] == "private key world-readable!; stored unencrypted; RSA < 2048 bits"
    assert en[13] == "private key readable by all users"
    assert en[11] == "sshd (OpenSSH server)" and de[11] == "sshd (OpenSSH-Server)"


def test_console_note_translated_but_stored_as_source(tmp_path, capsys):
    from pqcinv.core import Context
    c = Context(str(tmp_path / "o"), roots=None, probe_network=False, lang="en")
    try:
        c.note("Ohne Root sind nur eigene Prozesse in /proc sichtbar")
        c.log("[keys] Schluessel, Zertifikate, Keystores (nur Metadaten)")
    finally:
        c.cleanup()
    out = capsys.readouterr().out
    assert "NOTE: Without root only own processes are visible in /proc" in out
    assert "[keys] Keys, certificates, keystores (metadata only)" in out
    assert c.notes == ["Ohne Root sind nur eigene Prozesse in /proc sichtbar"]
    assert c.lang == "en"


# ------------------------------------------------------------------------------------------------ CLI
def _run(args, env=None, cwd=ROOT):
    return subprocess.run([sys.executable, "-m", "pqcinv"] + args, cwd=cwd, capture_output=True, text=True,
                          timeout=600, env=dict(os.environ, **(env or {})))


@need("openssl")
def test_cli_english_outputs_and_language_neutral_cbom(tmp_path):
    d = tmp_path / "srv"
    d.mkdir()
    subprocess.run(["openssl", "genrsa", "-out", str(d / "weak.key"), "1024"], check=True, capture_output=True)
    os.chmod(str(d / "weak.key"), 0o644)
    token = "a1B2c3D4e5" * 4
    (d / ".env").write_text("GITHUB_TOKEN=ghp_" + token + "\n")
    # different hash seeds per language on purpose: the CBOM must be neutral to the language AND to set order
    # (invariant 3; see tests/unit/test_determinism.py)
    seeds = {"de": {"PYTHONHASHSEED": "1"}, "en": {"PYTHONHASHSEED": "2"}}
    common = ["-m", "keys,secrets,configs", "--key-paths", str(d), "--secret-paths", str(d), "--no-probe"]
    outs = {}
    for lang in LANGS:
        out = tmp_path / lang
        r = _run(["-o", str(out), "--lang", lang] + common, env=seeds[lang])
        assert r.returncode == 2, r.stdout + r.stderr
        outs[lang] = (out, r.stdout)
    out, console = outs["en"]
    rep = (out / "report.md").read_text()
    assert "## 2. Migration priorities" in rep and "private key readable by all users" in rep
    assert not re.search(r"^## .*(Zusammenfassung|Migrationsprioritaeten|Schluessel)", rep, re.M)
    rows = list(csv.DictReader((out / "findings.csv").open(), delimiter=";"))
    assert rows[0]["priority"] == "P1 critical"
    assert "Done in" in console and "Fertig" not in console

    def neutral(lang):
        bom = json.loads((outs[lang][0] / "cbom.cdx.json").read_text())
        bom.pop("serialNumber")
        bom["metadata"].pop("timestamp")
        s = json.loads((outs[lang][0] / "summary.json").read_text())
        s.pop("seconds")
        return bom, s
    assert neutral("de") == neutral("en")

    key = (d / "weak.key").read_text().splitlines()[1]
    for p in out.rglob("*"):
        if p.is_file():
            txt = p.read_text(errors="replace")
            assert key not in txt and token not in txt, "secret material leaked into %s" % p


def test_cli_rejects_unknown_language(tmp_path):
    out = tmp_path / "o"
    r = _run(["-o", str(out), "--lang", "fr", "-m", "keys", "--no-probe"])
    assert r.returncode == 2 and "--lang" in r.stderr
    assert not out.exists()


def test_cli_help_in_english():
    r = _run(["--lang", "en", "--help"])
    assert r.returncode == 0
    assert "output directory" in r.stdout and "Ausgabeverzeichnis" not in r.stdout
    r = _run(["--help"])
    assert "Ausgabeverzeichnis" in r.stdout
    for args in (["--lang=en", "--help"], ["--la", "en", "--help"], ["--lang", "de", "--lang", "en", "--help"]):
        assert "output directory" in _run(args).stdout, args
    assert "Ausgabeverzeichnis" in _run(["--lang", "en", "--lang", "de", "--help"]).stdout


def test_default_language_ignores_locale(tmp_path):
    out = tmp_path / "o"
    r = _run(["-o", str(out), "-m", "configs", "--no-probe"], env={"LANG": "en_US.UTF-8", "LC_ALL": "en_US.UTF-8"})
    assert r.returncode in (0, 2), r.stderr
    assert "## 2. Migrationsprioritaeten" in (out / "report.md").read_text()


# ------------------------------------------------------------------------------------------------ service fixtures
def _service_scenarios():
    import inspect
    import test_services
    return [(n, f) for n, f in sorted(vars(test_services).items()) if n.startswith("test_") and callable(f)
            and set(inspect.signature(f).parameters) <= {"ctx", "tmp_path", "monkeypatch"}
            and "ctx" in inspect.signature(f).parameters]


@pytest.mark.parametrize("name,fn", _service_scenarios(), ids=lambda x: x if isinstance(x, str) else "")
def test_service_findings_render_without_german(name, fn, tmp_path, monkeypatch):
    """Every scenario of the service scanners (0009), rendered as English report and CSV: no German left."""
    import inspect
    from pqcinv.core import Context
    c = Context(str(tmp_path / "out"), roots=None, probe_network=False, lang="en")
    try:
        kw = {"ctx": c, "tmp_path": tmp_path / "root", "monkeypatch": monkeypatch}
        (tmp_path / "root").mkdir()
        fn(**{k: kw[k] for k in inspect.signature(fn).parameters})
        output.prioritize(c)
        rep = output.build_report(c, "c.json")
        output.write_csv(c, str(tmp_path / "f.csv"))
        txt = rep + (tmp_path / "f.csv").read_text(encoding="utf-8")
    finally:
        c.cleanup()
    left = sorted({m.group(0) for m in GERMAN.finditer(txt)})
    assert not left, [ln for ln in txt.splitlines() if GERMAN.search(ln)][:10]
