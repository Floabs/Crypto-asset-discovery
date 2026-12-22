"""SARIF 2.1.0 output (findings.sarif) for code-scanning and vulnerability dashboards.

One result per finding with migration priority P1-P4. One rule per priority reason (``output.prioritize``), with a
stable, language-neutral id; texts follow the run's language (``ctx.tr``), everything a machine keys on (ids, levels,
locations, fingerprints, properties) does not. Findings are located relative to the base id ``HOSTROOT``
(``file:///``). Rules that correspond to a weakness reference it in the CWE taxonomy (``run.taxonomies``,
``relationships``, GitHub ``external/cwe/cwe-N`` tags). No secret material: no snippets, not even the redacted hint of a secret.
"""
import datetime
import hashlib
import re
from urllib.parse import quote

from . import __version__
from .classify import classify
from .output import (PRIO_DE, WHY_EXPIRED_UNUSED, WHY_SECRET_GUESS, WHY_SECRET_SBOM, WHY_LATTICE_LEVEL, WHY_LATTICE_LONGLIVED, WHY_PLAINTEXT_EXPOSED, WHY_PLAINTEXT_LOCAL,
                     asset_name, translator)

SCHEMA_URI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
INFO_URI = "https://github.com/Floabs/Crypto-asset-discovery"
HELP_URI = INFO_URI + "/blob/main/openspec/specs/quantum-risk-classification/spec.md"
FINGERPRINT = "pqcInventoryFinding/v1"
BASE_ID = "HOSTROOT"
SARIF_RESULT_LIMIT = 25000      # GitHub code scanning rejects a run with more results

LEVEL = {1: "error", 2: "error", 3: "warning", 4: "note"}
SEVERITY = {1: "9.5", 2: "7.5", 3: "5.0", 4: "2.0"}       # GitHub: >=9 critical, >=7 high, >=4 medium, else low
LANG_TAG = {"de": "de-DE", "en": "en-US"}

# (rule id, default priority, priority reason as set by output.prioritize). The reason is a German message id and
# the rule's text; the id never changes when the wording does. tests/unit/test_sarif_html.py fails when
# prioritize() can assign a reason that is missing here.
SARIF_RULES = [
    ("pqc/world-readable-private-key", 1, "privater Schluessel fuer alle Benutzer lesbar"),
    ("pqc/broken-algorithm-in-use", 1, "klassisch gebrochenes Verfahren in Verwendung"),
    ("pqc/classical-kex-exposed", 1, "Schluesselaustausch ohne PQC an erreichbarem Dienst (Harvest-now-decrypt-later)"),
    ("pqc/unencrypted-service-exposed", 1, WHY_PLAINTEXT_EXPOSED),
    ("pqc/broken-algorithm-enabled", 2,
     "klassisch gebrochenes Verfahren aktiviert (nicht bevorzugt / Dienst nicht aktiv)"),
    ("pqc/classical-kex", 2, "Schluesselaustausch ohne PQC (Harvest-now-decrypt-later)"),
    ("pqc/embedded-public-key-crypto", 2, "eigene/eingebettete Public-Key-Krypto - nur durch Hersteller/Neubau migrierbar"),
    ("pqc/plaintext-secret-world-readable", 2, "Secret im Klartext, weltlesbar"),
    ("pqc/long-lived-vulnerable-certificate", 2, "quantum-unsicheres Zertifikat mit Gueltigkeit ueber 2030"),
    ("pqc/vulnerable-service-key", 2, "quantum-unsicherer Schluessel eines Dienstes"),
    ("pqc/embedded-legacy-crypto", 3, "eigene/eingebettete Implementierung veralteter Verfahren (MD5/SHA-1/DES ...)"),
    ("pqc/plaintext-secret", 3, "Secret im Klartext"),
    ("pqc/possible-secret", 3, WHY_SECRET_GUESS),
    ("pqc/expired-broken-certificate", 3, WHY_EXPIRED_UNUSED),
    ("pqc/classical-authentication", 3, "Schluesselaustausch PQ-Hybrid, Authentisierung noch klassisch (RSA/ECC)"),
    ("pqc/vulnerable-certificate", 3, "quantum-unsicheres Zertifikat (bei Erneuerung migrieren)"),
    ("pqc/vulnerable-user-key", 3, "quantum-unsicherer Benutzer-/sonstiger Schluessel"),
    ("pqc/vulnerable-public-key", 3, "quantum-unsicherer oeffentlicher Schluessel"),
    ("pqc/vulnerable-algorithm-configured", 3, "quantum-unsicheres Verfahren konfiguriert"),
    ("pqc/test-material", 4, "Test-/Beispielmaterial aus Softwarepaket (nicht produktiv, ggf. entfernen)"),
    ("pqc/trust-anchor-classical", 4, "Vertrauensanker/Keyring - Migration durch CA bzw. Distribution"),
    ("pqc/ca-store-trust-anchor", 4, "Vertrauensanker im CA-Store - Migration durch CA/Distribution"),
    ("pqc/embedded-symmetric-crypto", 4, "eigene/eingebettete symmetrische Krypto/Hashes"),
    ("pqc/secret-in-test-file", 4, "Secret in Test-/Beispieldatei"),
    ("pqc/secret-pattern-in-sbom", 4, WHY_SECRET_SBOM),
    ("pqc/cnsa2-gap", 4, "nicht CNSA-2.0-konform (AES-256/SHA-384 verlangt)"),
    ("pqc/legacy-or-cnsa2-gap", 4, "veraltet bzw. nicht CNSA-2.0-konform"),
    ("pqc/legacy-algorithm", 4, "veraltetes Verfahren"),
    ("pqc/unencrypted-service-local", 4, WHY_PLAINTEXT_LOCAL),
    ("pqc/lattice-below-highest-level", 4, WHY_LATTICE_LEVEL),
    ("pqc/long-lived-lattice-signature", 4, WHY_LATTICE_LONGLIVED),
]
RULE_BY_REASON = {reason: (rid, prio) for rid, prio, reason in SARIF_RULES}

# CWE taxonomy (run.taxonomies, SARIF 3.14.8). Taxon texts are MITRE's official English names in every language:
# they are the weakness's identity, not report text. A quantum-vulnerable algorithm has no CWE of its own; it is
# mapped to CWE-327 (risky algorithm), a strength/level gap (CNSA 2.0, lattice level) to CWE-326.
CWE_VERSION = "4.21"
CWE_RELEASE = "2026-10-28"
CWE_NAMES = {
    "312": "Cleartext Storage of Sensitive Information",
    "319": "Cleartext Transmission of Sensitive Information",
    "321": "Use of Hard-coded Cryptographic Key",
    "326": "Inadequate Encryption Strength",
    "327": "Use of a Broken or Risky Cryptographic Algorithm",
    "732": "Incorrect Permission Assignment for Critical Resource",
    "757": "Selection of Less-Secure Algorithm During Negotiation ('Algorithm Downgrade')",
}
# rule id -> CWE ids (numeric strings), most specific first. A rule missing here has no weakness of its own;
# tests/unit/test_sarif_cwe.py lists the allowed exceptions.
RULE_CWES = {
    "pqc/world-readable-private-key": ("732",),
    "pqc/broken-algorithm-in-use": ("327",),
    "pqc/classical-kex-exposed": ("327",),
    "pqc/unencrypted-service-exposed": ("319",),
    "pqc/broken-algorithm-enabled": ("757", "327"),
    "pqc/classical-kex": ("327",),
    "pqc/embedded-public-key-crypto": ("327",),
    "pqc/plaintext-secret-world-readable": ("312", "732"),
    "pqc/long-lived-vulnerable-certificate": ("327",),
    "pqc/vulnerable-service-key": ("327",),
    "pqc/embedded-legacy-crypto": ("327",),
    "pqc/plaintext-secret": ("312",),
    "pqc/possible-secret": ("312",),
    "pqc/expired-broken-certificate": ("327",),
    "pqc/classical-authentication": ("327",),
    "pqc/vulnerable-certificate": ("327",),
    "pqc/vulnerable-user-key": ("327",),
    "pqc/vulnerable-public-key": ("327",),
    "pqc/vulnerable-algorithm-configured": ("327",),
    "pqc/test-material": ("321",),
    "pqc/trust-anchor-classical": ("327",),
    "pqc/ca-store-trust-anchor": ("327",),
    "pqc/secret-in-test-file": ("312",),
    "pqc/secret-pattern-in-sbom": ("312",),
    "pqc/cnsa2-gap": ("326",),
    "pqc/legacy-or-cnsa2-gap": ("327", "326"),
    "pqc/legacy-algorithm": ("327",),
    "pqc/unencrypted-service-local": ("319",),
    "pqc/lattice-below-highest-level": ("326",),
    "pqc/long-lived-lattice-signature": ("327",),
}
OTHER = "pqc/other"           # a reason without a rule (never expected; the coverage test guards it)


def _clean(s):
    """Text safe for UTF-8 JSON: surrogate-escaped bytes of non-UTF-8 file names become U+FFFD."""
    s = "" if s is None else str(s)
    try:
        return s.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    except UnicodeEncodeError:              # a lone surrogate outside U+DC80-DCFF (e.g. from a JSON \\u escape)
        return s.encode("utf-8", "replace").decode("utf-8")


def uri_of(path):
    """Host path -> uri relative to HOSTROOT (file:///), percent-encoded; non-UTF-8 bytes keep their value."""
    try:
        return quote(path.lstrip("/"), safe="/", errors="surrogateescape")
    except UnicodeEncodeError:
        return quote(path.lstrip("/"), safe="/", errors="replace")


def fingerprint(a):
    """Stable id of a finding: its deduplication key from Inventory.add (kind, name, path or, where the scanner
    sets one, a finer key such as the certificate, SSH or PGP fingerprint, SPKI or secret rule), never priority or
    wording."""
    ident = repr(a["_key"]) if a.get("_key") is not None else repr((a["kind"], a["name"], a.get("path")))
    return hashlib.sha256(ident.encode("utf-8", "backslashreplace")).hexdigest()


def plain_text(s):
    """SARIF plain-text message (3.11.5/3.11.6): escape \\, [ and ] so host values cannot form embedded links."""
    return re.sub(r"([\\\[\]])", r"\\\1", _clean(s))


def _rule_name(rid):
    return "".join(w.capitalize() for w in rid.split("/", 1)[1].split("-"))


def _recommendation(a, t):
    """Short recommendation per algorithm family, worded as in report.md section 2."""
    recs, seen = [], set()
    for x in a.get("algorithms", []):
        c = classify(x)
        if not c or c["status"] in ("safe", "hybrid") or not c.get("recommendation") or c["family"] in seen:
            continue
        seen.add(c["family"])
        parts = c["recommendation"].split("; ")
        rec = t("sofort ersetzen, dann %s", t.text(parts[1])) if parts[0].startswith("Sofort") and len(parts) > 1 \
            else t.text(parts[0])
        recs.append("%s: %s" % (c["family"], rec))
    return " / ".join(recs[:2])


def _cwe_url(cid):
    return "https://cwe.mitre.org/data/definitions/%s.html" % cid


def _taxonomy(cwes):
    """The CWE toolComponent with one taxon per id in ``cwes`` (sorted numerically)."""
    taxa = [{"id": c, "name": "CWE-%s" % c, "shortDescription": {"text": CWE_NAMES[c]}, "helpUri": _cwe_url(c)}
            for c in sorted(cwes, key=int)]
    return {"name": "CWE", "fullName": "Common Weakness Enumeration", "organization": "MITRE",
            "version": CWE_VERSION, "releaseDateUtc": CWE_RELEASE, "informationUri": "https://cwe.mitre.org/",
            "isComprehensive": False, "shortDescription": {"text": "The MITRE Common Weakness Enumeration"},
            "taxa": taxa}


def _rule(rid, prio, reason, t, taxon_index=None):
    text = t.text(reason) if reason else t("Sonstiger Befund")
    cwes = RULE_CWES.get(rid, ())
    rule = {"id": rid, "name": _rule_name(rid),
            "shortDescription": {"text": _clean(text)},
            "fullDescription": {"text": _clean(t("Migrationsprioritaet %s: %s", t.text(PRIO_DE[prio]), text))},
            "helpUri": HELP_URI,
            "help": {"text": _clean(t("Einstufung, Prioritaet und Empfehlung je Verfahren stehen in report.md "
                                      "(Abschnitte 2 und 3) und in der CBOM."))},
            "defaultConfiguration": {"level": LEVEL[prio]},
            "properties": {"tags": ["security", "cryptography", "post-quantum"]
                           + ["external/cwe/cwe-%s" % c for c in cwes],     # GitHub code scanning shows these
                           "precision": "high",
                           "security-severity": SEVERITY[prio], "problem.severity": LEVEL[prio]}}
    if cwes:
        rule["relationships"] = [{"target": {"id": c, "index": taxon_index[c],
                                             "toolComponent": {"name": "CWE", "index": 0}},
                                  "kinds": ["relevant"]} for c in cwes]
    return rule


def _result(a, rid, t):
    p = a["priority"]
    name = asset_name(a, t)
    msg = t("%s: %s", t.text(a.get("priority_reason")) or t("Sonstiger Befund"), name)
    rec = _recommendation(a, t)
    if rec:
        msg += t(". Empfehlung: %s", rec)
    res = {"ruleId": rid, "level": LEVEL[p], "message": {"text": plain_text(msg)},
           "partialFingerprints": {FINGERPRINT: fingerprint(a)},
           "properties": {"priority": "P%d" % p, "status": a.get("status", "unknown"), "kind": a["kind"],
                          "algorithms": [_clean(x) for x in a.get("algorithms", [])],
                          "pqBasis": list(a.get("pq_basis") or [])}}
    path = a.get("path")
    if path:
        loc = {"physicalLocation": {"artifactLocation": {"uri": uri_of(path), "uriBaseId": BASE_ID}}}
        if a["kind"] == "secret" and isinstance(a.get("line"), int) and a["line"] > 0:
            loc["physicalLocation"]["region"] = {"startLine": a["line"]}
    else:
        # name is display text (follows --lang); fullyQualifiedName is the finding's language-neutral reference
        loc = {"logicalLocations": [{"name": _clean(name), "fullyQualifiedName": a.get("ref") or fingerprint(a),
                                     "kind": "resource"}]}
    res["locations"] = [loc]
    return res


def build_sarif(ctx, end=None):
    """SARIF log (dict) for ctx's prioritised inventory. ``end``: end time of the scan (default: now)."""
    t = translator(ctx)
    inv, sysi = ctx.inv, ctx.inv.system
    findings = [a for a in inv.assets if a.get("priority") in LEVEL]
    used, results = {}, []
    for a in findings:
        reason = a.get("priority_reason") or ""
        rid, prio = RULE_BY_REASON.get(reason, (OTHER, a["priority"]))
        if rid == OTHER:
            prio = min(prio, used.get(OTHER, (None, 4, ""))[1])
        used[rid] = (rid, prio, reason if rid != OTHER else "")
        results.append(_result(a, rid, t))
    results.sort(key=lambda r: (r["properties"]["priority"], r["ruleId"],
                                r["locations"][0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri", ""),
                                r["locations"][0].get("physicalLocation", {}).get("region", {}).get("startLine", 0),
                                r["partialFingerprints"][FINGERPRINT]))
    taxonomy = _taxonomy({c for rid in used for c in RULE_CWES.get(rid, ())})
    taxon_index = {x["id"]: i for i, x in enumerate(taxonomy["taxa"])}
    rules = [_rule(rid, prio, reason, t, taxon_index) for rid, prio, reason in sorted(used.values())]
    index = {r["id"]: i for i, r in enumerate(rules)}
    for r in results:
        r["ruleIndex"] = index[r["ruleId"]]
    end = end or datetime.datetime.now(datetime.timezone.utc)
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    host = _clean(sysi.get("hostname", ""))
    run = {
        "tool": {"driver": {"name": "pqc-inventory", "version": __version__, "semanticVersion": __version__,
                            "informationUri": INFO_URI, "rules": rules}},
        "automationDetails": {"id": "pqc-inventory/%s/" % (host or "host")},
        "originalUriBaseIds": {BASE_ID: {"uri": "file:///",
                                         "description": {"text": _clean(t("Dateisystem des gescannten Hosts %s",
                                                                          host))}}},
        "invocations": [{"executionSuccessful": True,
                         "startTimeUtc": ctx.started.astimezone(datetime.timezone.utc).strftime(fmt),
                         "endTimeUtc": end.astimezone(datetime.timezone.utc).strftime(fmt),
                         "toolExecutionNotifications": [{"level": "note", "message": {"text": plain_text(t.text(n))}}
                                                        for n in ctx.notes]}],
        "language": LANG_TAG.get(t.lang, t.lang),
        "columnKind": "unicodeCodePoints",
        "results": results,
        "properties": {"host": host, "os": _clean(sysi.get("os_pretty", "")),
                       "findingsByPriority": {"P%d" % p: sum(1 for a in findings if a["priority"] == p)
                                              for p in (1, 2, 3, 4)}},
    }
    if taxonomy["taxa"]:
        run["taxonomies"] = [taxonomy]
        run["tool"]["driver"]["supportedTaxonomies"] = [{"name": "CWE", "index": 0}]
    if not ctx.notes:
        del run["invocations"][0]["toolExecutionNotifications"]
    return {"$schema": SCHEMA_URI, "version": "2.1.0", "runs": [run]}

