"""Vergleich zweier Scans: pqc-inventory diff ALT NEU

Liest zwei CycloneDX-CBOMs (Scan-Ausgabeverzeichnis oder Datei), ordnet die Fundstellen einander zu und klassifiziert
jede Aenderung (migriert, verbessert, verschlechtert = Regression, geaendert, neu, entfallen). Reine Funktion der
beiden Eingaben: kein Zugriff auf den Host, keine Zeitstempel des Vergleichslaufs, sortierte Ausgabe.

Exit-Codes wie diff(1): 0 = keine Regression, 1 = mindestens eine Regression, 2 = Aufruf- oder Eingabefehler.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sys

from . import __version__
from .i18n import AUTO, resolve_lang

FORMAT = "pqc-inventory-diff"
FORMAT_VERSION = 1
EXIT_OK, EXIT_REGRESSION, EXIT_ERROR = 0, 1, 2

# Schwere: hoeher = schlechter. Prioritaet zuerst, Status bricht Gleichstand (design.md, Entscheidung 3).
STATUS_SEV = {"broken": 5, "vulnerable": 4, "legacy": 3, "unknown": 2, "hybrid": 1, "safe": 0}
NOT_PQ = ("broken", "vulnerable", "legacy")
PQ = ("hybrid", "safe")
REGRESSION_NEW_PRIORITIES = (1, 2)

# Attribute einer Fundstelle, deren Aenderung "geaendert" bedeutet (design.md, Entscheidung 9).
COMPARED_PROPS = ("pqc:status", "pqc:priority", "pqc:key_algorithm", "pqc:key", "pqc:signature_algorithm",
                  "pqc:kex_status", "pqc:kex", "pqc:authentication", "pqc:ciphers", "pqc:macs", "pqc:pq_basis",
                  "pqc:flags", "pqc:used_by", "pqc:exposed", "pqc:encrypted", "pqc:protection", "pqc:count")
CHANGE_ORDER = ("regressed", "improved", "changed", "added", "removed")


class InputError(Exception):
    pass


# ------------------------------------------------------------------------------------------------ Texte
# Eigener kleiner Katalog (design.md, Entscheidung 7). Schluessel sind Kurz-IDs; jede Sprache hat jeden Schluessel.
TEXT = {
    "de": {
        "title": "Vergleich zweier Krypto-Inventare",
        "old": "Alt", "new": "Neu", "host": "Host", "os": "Betriebssystem", "time": "Scan-Zeitpunkt",
        "tool": "pqc-inventory", "root": "Als root gescannt", "source": "Quelle", "yes": "ja", "no": "nein",
        "caveats": "Einschraenkungen des Vergleichs",
        "cav_host": "Unterschiedliche Hosts (%s / %s): Unterschiede koennen vom Host statt von einer Aenderung kommen.",
        "cav_root": "Unterschiedliche Rechte (root: %s / %s): ohne root sind private Schluessel anderer Benutzer, "
                    "/etc/shadow und 'sshd -T' nicht sichtbar, Fundstellen koennen deshalb fehlen oder neu sein.",
        "cav_tool": "Unterschiedliche pqc-inventory-Versionen (%s / %s): geaenderte Regeln koennen Einstufungen "
                    "und Zuordnungen verschieben.",
        "cav_time": "NEU (%s) ist aelter als ALT (%s): Reihenfolge der Argumente pruefen.",
        "summary": "Zusammenfassung",
        "verdict_bad": "**%d Regression(en)** - Exit-Code 1.",
        "verdict_ok": "**Keine Regression** - Exit-Code 0.",
        "category": "Kategorie", "count": "Anzahl",
        "c_migrated": "auf PQC migriert", "c_improved": "verbessert (inkl. migriert)",
        "c_regressed": "verschlechtert", "c_added": "neu", "c_removed": "entfallen", "c_changed": "sonst geaendert",
        "c_unchanged": "unveraendert", "c_regressions": "Regressionen gesamt (verschlechtert + neu mit P1/P2)",
        "by_priority": "Fundstellen je Prioritaet", "priority": "Prioritaet", "delta": "Differenz",
        "s_regressions": "Regressionen",
        "s_regressions_intro": "Verschlechterte Fundstellen und neue Fundstellen mit Prioritaet P1/P2.",
        "s_migrated": "Auf PQC migriert",
        "s_improved": "Sonst verbessert",
        "s_added": "Neue Fundstellen",
        "s_removed": "Entfallene Fundstellen",
        "s_changed": "Sonstige Aenderungen",
        "s_algorithms": "Verfahren",
        "s_libraries": "Bibliotheken",
        "none": "keine",
        "kind": "Art", "name": "Name", "location": "Ort", "reason": "Grund (neu)", "reason_old": "Grund (alt)",
        "status": "Status", "attributes": "Geaenderte Attribute", "how": "Zuordnung", "change": "Aenderung",
        "version": "Version", "pqc_capable": "PQC-faehig", "basis": "Basis",
        "m_ref": "gleiche Fundstelle", "m_location": "ersetzt am selben Ort", "m_new": "neu",
        "a_added": "neu", "a_removed": "entfallen", "a_reclassified": "umgestuft", "a_changed": "geaendert",
        "no_changes": "Keine Unterschiede zwischen den beiden Inventaren.",
        "footer": "Erstellt mit pqc-inventory %s (diff). Maschinenlesbar: `diff.json` bzw. `--json`.",
        "err_missing": "Datei oder Verzeichnis nicht gefunden: %s",
        "err_nocbom": "Kein cbom.cdx.json im Verzeichnis %s",
        "err_json": "Keine gueltige JSON-Datei: %s (%s)",
        "err_notcdx": "Keine CycloneDX-BOM (bomFormat fehlt oder ist nicht CycloneDX): %s",
        "console": "%d Regression(en), %d migriert, %d verbessert, %d neu, %d entfallen, %d geaendert",
        "written": "Geschrieben: %s",
        "help_desc": "Vergleicht zwei Scans (Ausgabeverzeichnis oder cbom.cdx.json): was migriert wurde, was neu ist, "
                     "was sich verschlechtert hat. Exit-Code 0 = keine Regression, 1 = Regression, 2 = Fehler.",
        "help_old": "aelterer Scan (Verzeichnis oder CBOM-Datei)",
        "help_new": "neuerer Scan (Verzeichnis oder CBOM-Datei)",
        "help_out": "diff.md und diff.json in dieses Verzeichnis schreiben statt Markdown auf stdout",
        "help_json": "den Vergleich als JSON auf stdout ausgeben",
        "help_lang": "Sprache des Markdown-Berichts (Standard: de; auto = aus der Umgebung, sonst en); JSON ist "
                     "sprachneutral",
    },
    "en": {
        "title": "Comparison of two crypto inventories",
        "old": "Old", "new": "New", "host": "Host", "os": "Operating system", "time": "Scan time",
        "tool": "pqc-inventory", "root": "Scanned as root", "source": "Source", "yes": "yes", "no": "no",
        "caveats": "Limits of this comparison",
        "cav_host": "Different hosts (%s / %s): differences may come from the host rather than from a change.",
        "cav_root": "Different privileges (root: %s / %s): without root, other users' private keys, /etc/shadow and "
                    "'sshd -T' are not visible, so findings may be missing or new for that reason.",
        "cav_tool": "Different pqc-inventory versions (%s / %s): changed rules can shift classifications and matching.",
        "cav_time": "NEW (%s) is older than OLD (%s): check the order of the arguments.",
        "summary": "Summary",
        "verdict_bad": "**%d regression(s)** - exit code 1.",
        "verdict_ok": "**No regression** - exit code 0.",
        "category": "Category", "count": "Count",
        "c_migrated": "migrated to PQC", "c_improved": "improved (incl. migrated)",
        "c_regressed": "worsened", "c_added": "new", "c_removed": "removed", "c_changed": "otherwise changed",
        "c_unchanged": "unchanged", "c_regressions": "regressions in total (worsened + new with P1/P2)",
        "by_priority": "Findings per priority", "priority": "Priority", "delta": "Difference",
        "s_regressions": "Regressions",
        "s_regressions_intro": "Worsened findings and new findings with priority P1/P2.",
        "s_migrated": "Migrated to PQC",
        "s_improved": "Otherwise improved",
        "s_added": "New findings",
        "s_removed": "Removed findings",
        "s_changed": "Other changes",
        "s_algorithms": "Algorithms",
        "s_libraries": "Libraries",
        "none": "none",
        "kind": "Kind", "name": "Name", "location": "Location", "reason": "Reason (new)", "reason_old": "Reason (old)",
        "status": "Status", "attributes": "Changed attributes", "how": "Matched as", "change": "Change",
        "version": "Version", "pqc_capable": "PQC capable", "basis": "Basis",
        "m_ref": "same finding", "m_location": "replaced at same location", "m_new": "new",
        "a_added": "new", "a_removed": "removed", "a_reclassified": "reclassified", "a_changed": "changed",
        "no_changes": "No differences between the two inventories.",
        "footer": "Generated by pqc-inventory %s (diff). Machine-readable: `diff.json` or `--json`.",
        "err_missing": "File or directory not found: %s",
        "err_nocbom": "No cbom.cdx.json in directory %s",
        "err_json": "Not a valid JSON file: %s (%s)",
        "err_notcdx": "Not a CycloneDX BOM (bomFormat missing or not CycloneDX): %s",
        "console": "%d regression(s), %d migrated, %d improved, %d new, %d removed, %d changed",
        "written": "Written: %s",
        "help_desc": "Compares two scans (output directory or cbom.cdx.json): what was migrated, what is new, what got "
                     "worse. Exit code 0 = no regression, 1 = regression, 2 = error.",
        "help_old": "older scan (directory or CBOM file)",
        "help_new": "newer scan (directory or CBOM file)",
        "help_out": "write diff.md and diff.json into this directory instead of Markdown on stdout",
        "help_json": "print the comparison as JSON on stdout",
        "help_lang": "language of the Markdown report (default: de; auto = from the environment, else en); JSON is "
                     "language-neutral",
    },
}
STATUS_TEXT = {
    "de": {"broken": "klassisch gebrochen", "vulnerable": "quantum-unsicher", "legacy": "veraltet",
           "hybrid": "PQ-Hybrid", "safe": "quantum-resistent", "unknown": "unbekannt"},
    "en": {"broken": "classically broken", "vulnerable": "quantum-vulnerable", "legacy": "legacy",
           "hybrid": "PQ hybrid", "safe": "quantum-resistant", "unknown": "unknown"},
}
KIND_TEXT = {
    "de": {"certificate": "Zertifikat", "private-key": "privater Schluessel", "public-key": "oeffentlicher Schluessel",
           "dh-parameters": "DH-Parameter", "csr": "CSR", "keystore": "Keystore", "protocol": "Protokoll",
           "config": "Konfiguration", "binary": "Binary", "secret": "Secret"},
    "en": {"certificate": "certificate", "private-key": "private key", "public-key": "public key",
           "dh-parameters": "DH parameters", "csr": "CSR", "keystore": "keystore", "protocol": "protocol",
           "config": "configuration", "binary": "binary", "secret": "secret"},
}
LANGS = tuple(sorted(TEXT))
DEFAULT_LANG = "de"


# ------------------------------------------------------------------------------------------------ Einlesen
def load(path):
    """CBOM aus einem Scan-Verzeichnis oder einer Datei laden. Fehler -> InputError(Text-ID, Argumente)."""
    if os.path.isdir(path):
        f = os.path.join(path, "cbom.cdx.json")
        if not os.path.isfile(f):
            raise InputError("err_nocbom", path)
        path = f
    elif not os.path.isfile(path):
        raise InputError("err_missing", path)
    try:
        with open(path, encoding="utf-8") as fh:
            bom = json.load(fh)
    except (ValueError, UnicodeDecodeError, RecursionError) as ex:
        raise InputError("err_json", path, str(ex)[:200])
    except OSError as ex:
        raise InputError("err_json", path, ex.strerror or str(ex))
    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX" or not isinstance(bom.get("components", []), list):
        raise InputError("err_notcdx", path)
    return path, bom


def _props(c):
    out = {}
    for p in c.get("properties") or []:
        if isinstance(p, dict) and "name" in p and p["name"] not in out:
            out[p["name"]] = str(p.get("value", ""))
    return out


def _location(c):
    occ = ((c.get("evidence") or {}).get("occurrences") or [])
    locs = sorted(o.get("location", "") for o in occ if isinstance(o, dict) and o.get("location"))
    return locs[0] if locs else ""


def parse_priority(label):
    """'P1 kritisch' -> 1, 'OK' -> 0, sonst None."""
    m = re.match(r"\s*P([1-4])\b", label or "")
    if m:
        return int(m.group(1))
    return 0 if (label or "").strip().upper().startswith("OK") else None


def prio_label(p):
    return None if p is None else ("OK" if p == 0 else "P%d" % p)


def severity(item):
    p = item.get("priority")
    psev = 0 if not p else 5 - p
    return (psev, STATUS_SEV.get(item.get("status") or "unknown", STATUS_SEV["unknown"]))


def _tools_version(meta):
    tools = meta.get("tools")
    comps = tools.get("components", []) if isinstance(tools, dict) else (tools if isinstance(tools, list) else [])
    for t in comps:
        if isinstance(t, dict) and t.get("name") == "pqc-inventory":
            return t.get("version")
    return None


def _secret_ref(name, loc):
    """bom-ref of a secret finding since 0.2.0 (one per file and rule, key of Inventory.add in scanners/secrets.py)."""
    return "secret:" + hashlib.sha1(repr(("secret", loc, name)).encode()).hexdigest()[:12]


def _add_old_secret(findings, f):
    """Scans before 0.2.0 list every matching line of a secret (0018): fold them into one finding per file and rule,
    so that they compare with newer scans. The worst line decides; the priority counts stay those of the old scan."""
    g = findings.get(f["ref"])
    if g is None:
        findings[f["ref"]] = dict(f, attrs=dict(f["attrs"], **{"pqc:count": "1"}), priorities=[f["priority"]])
        return
    n = int(g["attrs"]["pqc:count"]) + 1
    g["priorities"].append(f["priority"])
    if severity(f) > severity(g):
        g.update(f, attrs=dict(f["attrs"]))
    g["attrs"]["pqc:count"] = str(n)


def extract(path, bom):
    """Fundstellen, Verfahren, Bibliotheken und Metadaten einer CBOM in vergleichbarer Form."""
    meta = bom.get("metadata") or {}
    host = meta.get("component") or {}
    hp = _props(host)
    root = hp.get("scan:root")
    info = {"source": path, "host": host.get("name"), "os": host.get("version"), "timestamp": meta.get("timestamp"),
            "tool_version": _tools_version(meta), "scan_root": None if root is None else root == "true"}
    deps = {}
    for d in bom.get("dependencies") or []:
        if isinstance(d, dict) and d.get("ref"):
            deps.setdefault(d["ref"], set()).update(r for r in d.get("dependsOn") or [] if str(r).startswith("algo:"))
    findings, algorithms, libraries = {}, {}, {}
    for c in bom.get("components") or []:
        if not isinstance(c, dict):
            continue
        ctype = c.get("type", "")
        cp = c.get("cryptoProperties") or {}
        asset_type = cp.get("assetType", "")
        ref = c.get("bom-ref")
        props = _props(c)
        loc = _location(c)
        if ctype == "library":
            key = ref or "lib:" + str(c.get("name"))
            libraries.setdefault(key, {"ref": key, "name": c.get("name") or key, "version": c.get("version"),
                                       "pqc_capable": props.get("pqc:pqc_capable"), "status": props.get("pqc:status")})
        elif asset_type == "algorithm":
            key = ref or "algo:" + str(c.get("name"))
            algorithms.setdefault(key, {"ref": key, "name": c.get("name") or key, "status": props.get("pqc:status"),
                                        "basis": props.get("pqc:math_basis")})
        elif ctype == "operating-system" and ref == "host":
            continue
        else:
            kind = ref.split(":", 1)[0] if ref and ":" in ref else (asset_type or ctype or "component")
            key = ref or "~%s:%s@%s" % (kind, c.get("name"), loc)
            attrs = {k: props[k] for k in COMPARED_PROPS if props.get(k)}
            cert = cp.get("certificateProperties") or {}
            rcm = cp.get("relatedCryptoMaterialProperties") or {}
            for k, v in (("notValidAfter", cert.get("notValidAfter")), ("size", rcm.get("size")),
                         ("expirationDate", rcm.get("expirationDate")), ("version", c.get("version"))):
                if v not in (None, ""):
                    attrs[k] = str(v)
            if deps.get(key):
                attrs["algorithms"] = ", ".join(sorted(deps[key]))
            f = {"ref": key, "kind": kind, "name": c.get("name") or key, "location": loc,
                 "status": props.get("pqc:status") or "unknown", "priority": parse_priority(props.get("pqc:priority")),
                 "reason": props.get("pqc:priority_reason") or "", "attrs": attrs}
            if kind == "secret" and loc.startswith("/") and "pqc:count" not in props:     # fleet CBOMs: "host:/path"
                f["ref"] = _secret_ref(f["name"], loc)
                _add_old_secret(findings, f)
            else:
                findings.setdefault(key, f)
    return info, findings, algorithms, libraries


# ------------------------------------------------------------------------------------------------ Vergleich
def _side(f):
    return {"ref": f["ref"], "name": f["name"], "location": f["location"], "status": f["status"],
            "priority": prio_label(f["priority"]), "reason": f["reason"]}


def _more_secrets(o, n):
    """A further secret in a file that already has some is as bad as a new finding with P1/P2 (0018)."""
    co, cn = o["attrs"].get("pqc:count", ""), n["attrs"].get("pqc:count", "")
    return n["kind"] == "secret" and n["priority"] in REGRESSION_NEW_PRIORITIES and \
        co.isdecimal() and cn.isdecimal() and int(cn) > int(co)


def _classify_pair(o, n, match):
    changed = sorted(k for k in set(o["attrs"]) | set(n["attrs"]) if o["attrs"].get(k) != n["attrs"].get(k))
    so, sn = severity(o), severity(n)
    if sn > so or (sn == so and _more_secrets(o, n)):
        change = "regressed"
    elif sn < so:
        change = "improved"
    elif changed or match == "location":
        change = "changed"
    else:
        change = "unchanged"
    return {"change": change, "match": match, "kind": n["kind"], "name": n["name"], "location": n["location"] or o["location"],
            "migrated": change == "improved" and o["status"] in NOT_PQ and n["status"] in PQ,
            "regression": change == "regressed", "attributes": changed,
            "attribute_values": {k: {"old": o["attrs"].get(k), "new": n["attrs"].get(k)} for k in changed},
            "old": _side(o), "new": _side(n)}


def compare(old, new):
    """Vergleich zweier extract()-Ergebnisse. Liefert das sprachneutrale Diff-Dokument."""
    oi, of, oa, ol = old
    ni, nf, na, nl = new
    entries = []
    common = sorted(set(of) & set(nf))
    for ref in common:
        entries.append(_classify_pair(of[ref], nf[ref], "ref"))
    gone = {r: of[r] for r in of if r not in nf}
    fresh = {r: nf[r] for r in nf if r not in of}
    # Stufe 2: eindeutige Paare gleicher Art am gleichen Ort (design.md, Entscheidung 2). Eindeutig heisst: der Ort hat
    # in JEDEM der beiden Scans genau eine Fundstelle dieser Art. Sonst wuerde in einem CA-Buendel, in dem 49 von 50
    # Zertifikaten per bom-ref zusammenpassen, ein fremdes neues Zertifikat als "Ersatz" des entfallenen gelten - und
    # damit die Regel "neu mit P1/P2 = Regression" umgehen.
    occupancy_old, occupancy_new = _occupancy(of), _occupancy(nf)
    by_loc_old, by_loc_new = {}, {}
    for r, f in gone.items():
        if f["location"]:
            by_loc_old.setdefault((f["kind"], f["location"]), []).append(r)
    for r, f in fresh.items():
        if f["location"]:
            by_loc_new.setdefault((f["kind"], f["location"]), []).append(r)
    for k in sorted(set(by_loc_old) & set(by_loc_new)):
        if occupancy_old.get(k) == 1 and occupancy_new.get(k) == 1:
            ro, rn = by_loc_old[k][0], by_loc_new[k][0]
            entries.append(_classify_pair(gone.pop(ro), fresh.pop(rn), "location"))
    for f in gone.values():
        entries.append({"change": "removed", "match": None, "kind": f["kind"], "name": f["name"],
                        "location": f["location"], "migrated": False, "regression": False, "attributes": [],
                        "attribute_values": {}, "old": _side(f), "new": None})
    for f in fresh.values():
        entries.append({"change": "added", "match": None, "kind": f["kind"], "name": f["name"],
                        "location": f["location"], "migrated": False,
                        "regression": f["priority"] in REGRESSION_NEW_PRIORITIES, "attributes": [],
                        "attribute_values": {}, "old": None, "new": _side(f)})
    unchanged = sum(1 for e in entries if e["change"] == "unchanged")
    entries = [e for e in entries if e["change"] != "unchanged"]
    entries.sort(key=_entry_key)

    algos = []
    for ref in sorted(set(oa) | set(na)):
        a, b = oa.get(ref), na.get(ref)
        if a and b:
            if (a["status"], a["basis"]) == (b["status"], b["basis"]):
                continue
            ch = "reclassified"
        else:
            ch = "added" if b else "removed"
        x = b or a
        algos.append({"change": ch, "name": x["name"], "ref": ref,
                      "old": {"status": a["status"], "basis": a["basis"]} if a else None,
                      "new": {"status": b["status"], "basis": b["basis"]} if b else None})
    libs = []
    for ref in sorted(set(ol) | set(nl)):
        a, b = ol.get(ref), nl.get(ref)
        fields = ("version", "pqc_capable", "status")
        if a and b:
            diff = [k for k in fields if a[k] != b[k]]
            if not diff:
                continue
            ch = "changed"
        else:
            ch, diff = ("added" if b else "removed"), []
        x = b or a
        libs.append({"change": ch, "name": x["name"], "ref": ref, "attributes": diff,
                     "old": {k: a[k] for k in fields} if a else None, "new": {k: b[k] for k in fields} if b else None})

    caveats = []
    if oi["host"] != ni["host"]:
        caveats.append({"code": "host", "old": oi["host"], "new": ni["host"]})
    if oi["scan_root"] != ni["scan_root"]:
        caveats.append({"code": "root", "old": oi["scan_root"], "new": ni["scan_root"]})
    if oi["tool_version"] != ni["tool_version"]:
        caveats.append({"code": "tool", "old": oi["tool_version"], "new": ni["tool_version"]})
    to, tn = _when(oi["timestamp"]), _when(ni["timestamp"])
    if to and tn and tn < to:
        caveats.append({"code": "time", "old": oi["timestamp"], "new": ni["timestamp"]})

    count = {c: sum(1 for e in entries if e["change"] == c) for c in CHANGE_ORDER}
    summary = dict(count, unchanged=unchanged, migrated=sum(1 for e in entries if e["migrated"]),
                   regressions=sum(1 for e in entries if e["regression"]),
                   by_priority={"old": _prio_counts(of), "new": _prio_counts(nf)},
                   algorithms={c: sum(1 for a in algos if a["change"] == c) for c in ("added", "removed", "reclassified")},
                   libraries={c: sum(1 for a in libs if a["change"] == c) for c in ("added", "removed", "changed")})
    return {"format": FORMAT, "format_version": FORMAT_VERSION, "tool_version": __version__,
            "old": oi, "new": ni, "caveats": caveats, "summary": summary,
            "findings": entries, "algorithms": algos, "libraries": libs}


def _occupancy(findings):
    out = {}
    for f in findings.values():
        if f["location"]:
            k = (f["kind"], f["location"])
            out[k] = out.get(k, 0) + 1
    return out


def _when(ts):
    """ISO-8601-Zeitpunkt (CycloneDX date-time, mit Z oder Offset, optional Sekundenbruchteil) -> UTC; sonst None."""
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:?\d\d)?$", ts or "")
    if not m:
        return None
    try:
        t = datetime.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    try:            # 0001-01-01T00:00:00+01:00 oder 9999-12-31T23:59:59.9-01:00 liegen ausserhalb von datetime
        if m.group(2):
            t += datetime.timedelta(seconds=float("0" + m.group(2)))
        z = m.group(3)
        if z and z != "Z":
            sign = 1 if z[0] == "+" else -1
            hh, mm = int(z[1:3]), int(z[-2:])
            t -= sign * datetime.timedelta(hours=hh, minutes=mm)
    except OverflowError:
        return None
    return t


def _prio_counts(findings):
    out = {k: 0 for k in ("P1", "P2", "P3", "P4", "OK")}
    for f in findings.values():
        for p in f.get("priorities", [f["priority"]]):
            lab = prio_label(p)
            if lab:
                out[lab] += 1
    return out


def _entry_key(e):
    side = e["new"] or e["old"]
    worst = max(severity(_sev_input(e["new"])) if e["new"] else (0, 0),
                severity(_sev_input(e["old"])) if e["old"] else (0, 0))
    return (not e["regression"], tuple(-x for x in worst), CHANGE_ORDER.index(e["change"]), e["kind"], e["name"],
            e["location"], side["ref"])


def _sev_input(side):
    return {"priority": parse_priority(side["priority"]), "status": side["status"]}


# ------------------------------------------------------------------------------------------------ Ausgabe
def to_json(doc):
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


class _T:
    def __init__(self, lang):
        self.lang = lang if lang in TEXT else DEFAULT_LANG
        self.m = TEXT[self.lang]

    def __call__(self, key, *args):
        s = self.m[key]
        return s % args if args else s

    def status(self, code):
        return STATUS_TEXT[self.lang].get(code or "unknown", code or "")

    def finding_text(self, s):
        """Text, den der Scan in die CBOM geschrieben hat (Prioritaetsgrund): deutsch gespeichert, ueber den
        Katalog aus pqcinv/i18n.py (0005) uebersetzt; Unbekanntes bleibt unveraendert."""
        if not s:
            return ""
        if self.lang == "de":
            return s
        from .i18n import Translator
        return Translator(self.lang).text(s)

    def kind(self, code):
        return KIND_TEXT[self.lang].get(code, code)


_CTRL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _esc(x):
    """Wert aus einer (fremden) CBOM fuer Markdown entschaerfen: eine Zeile, keine Steuerzeichen (Terminal), kein HTML,
    keine Links/Bilder (ohne "[" kein "![...]"), keine Tabellen-Trenner."""
    s = _CTRL.sub(" ", "" if x is None else str(x))
    for a, b in (("\\", "\\\\"), ("|", "\\|"), ("`", "'"), ("<", "&lt;"), ("[", "\\["), ("]", "\\]")):
        s = s.replace(a, b)
    return s


def _short(v, n=40):
    if v is None:
        return "-"
    return v if len(v) <= n else v[:n - 3] + "..."


def _table(header, rows):
    out = ["| " + " | ".join(_esc(h) for h in header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(_esc(c) for c in r) + " |" for r in rows]
    return out


def _arrow(a, b):
    if a == b or a is None:            # unveraendert oder neu: nur der aktuelle Wert
        return b
    if b is None:                      # entfallen: nur der alte Wert (die Spalte "Aenderung" sagt es)
        return a
    return "%s -> %s" % (a or "-", b or "-")


def to_markdown(doc, lang=DEFAULT_LANG):
    t = _T(lang)
    o, n, s = doc["old"], doc["new"], doc["summary"]
    yn = lambda v: "-" if v is None else t("yes") if v else t("no")
    L = ["# " + t("title"), ""]
    L += _table(["", t("old"), t("new")], [
        [t("source"), o["source"], n["source"]], [t("host"), o["host"], n["host"]], [t("os"), o["os"], n["os"]],
        [t("time"), o["timestamp"], n["timestamp"]], [t("tool"), o["tool_version"], n["tool_version"]],
        [t("root"), yn(o["scan_root"]), yn(n["scan_root"])]])
    if doc["caveats"]:
        L += ["", "## " + t("caveats"), ""]
        for c in doc["caveats"]:
            a, b = (yn(c["old"]), yn(c["new"])) if c["code"] == "root" else (c["old"] or "-", c["new"] or "-")
            if c["code"] == "time":
                a, b = b, a
            L.append("- " + t("cav_" + c["code"], _esc(a), _esc(b)))
    L += ["", "## " + t("summary"), "", t("verdict_bad", s["regressions"]) if s["regressions"] else t("verdict_ok"), ""]
    L += _table([t("category"), t("count")], [
        [t("c_regressions"), s["regressions"]], [t("c_migrated"), s["migrated"]], [t("c_improved"), s["improved"]],
        [t("c_regressed"), s["regressed"]], [t("c_added"), s["added"]], [t("c_removed"), s["removed"]],
        [t("c_changed"), s["changed"]], [t("c_unchanged"), s["unchanged"]]])
    po, pn = s["by_priority"]["old"], s["by_priority"]["new"]
    L += ["", "### " + t("by_priority"), ""]
    L += _table([t("priority"), t("old"), t("new"), t("delta")],
                [[p, po[p], pn[p], "%+d" % (pn[p] - po[p])] for p in ("P1", "P2", "P3", "P4", "OK")])

    def side(x, k):
        return x[k] if x else None

    def prio(e):
        return _arrow(side(e["old"], "priority"), side(e["new"], "priority"))

    def stat(e):
        return _arrow(t.status(side(e["old"], "status")) if e["old"] else None,
                      t.status(side(e["new"], "status")) if e["new"] else None)

    def name(e):
        return _arrow(side(e["old"], "name"), side(e["new"], "name"))

    def attrs(e):
        vals = e.get("attribute_values", {})
        return "; ".join("%s: %s" % (k[4:] if k.startswith("pqc:") else k,
                                     _arrow(_short(vals.get(k, {}).get("old")), _short(vals.get(k, {}).get("new"))))
                         for k in e["attributes"])

    def yn_s(v):
        return {"true": t("yes"), "false": t("no")}.get(v, v)

    def how(e):
        return t("m_" + e["match"]) if e["match"] else t("m_new")

    F = doc["findings"]
    if not F and not doc["algorithms"] and not doc["libraries"]:
        L += ["", t("no_changes")]
    sections = [
        ("s_regressions", [e for e in F if e["regression"]], "regression"),
        ("s_migrated", [e for e in F if e["migrated"]], "pair"),
        ("s_improved", [e for e in F if e["change"] == "improved" and not e["migrated"]], "pair"),
        ("s_added", [e for e in F if e["change"] == "added" and not e["regression"]], "added"),
        ("s_removed", [e for e in F if e["change"] == "removed"], "removed"),
        ("s_changed", [e for e in F if e["change"] == "changed"], "changed"),
    ]
    for key, rows, shape in sections:
        if not rows:
            continue
        L += ["", "## %s (%d)" % (t(key), len(rows)), ""]
        if key == "s_regressions":
            L += [t("s_regressions_intro"), ""]
        if shape in ("regression", "pair"):
            L += _table([t("priority"), t("status"), t("kind"), t("name"), t("location"), t("how"), t("reason")],
                        [[prio(e), stat(e), t.kind(e["kind"]), name(e), e["location"], how(e),
                          t.finding_text(side(e["new"], "reason"))] for e in rows])
        elif shape == "added":
            L += _table([t("priority"), t("status"), t("kind"), t("name"), t("location"), t("reason")],
                        [[e["new"]["priority"] or "-", t.status(e["new"]["status"]), t.kind(e["kind"]), e["name"],
                          e["location"], t.finding_text(e["new"]["reason"])] for e in rows])
        elif shape == "removed":
            L += _table([t("priority"), t("status"), t("kind"), t("name"), t("location"), t("reason_old")],
                        [[e["old"]["priority"] or "-", t.status(e["old"]["status"]), t.kind(e["kind"]), e["name"],
                          e["location"], t.finding_text(e["old"]["reason"])] for e in rows])
        else:
            L += _table([t("priority"), t("status"), t("kind"), t("name"), t("location"), t("how"), t("attributes")],
                        [[prio(e), stat(e), t.kind(e["kind"]), name(e), e["location"], how(e), attrs(e)]
                         for e in rows])
    if doc["algorithms"]:
        L += ["", "## %s (%d)" % (t("s_algorithms"), len(doc["algorithms"])), ""]
        L += _table([t("change"), t("name"), t("status"), t("basis")],
                    [[t("a_" + a["change"]), a["name"],
                      _arrow(t.status(a["old"]["status"]) if a["old"] else None,
                             t.status(a["new"]["status"]) if a["new"] else None),
                      _arrow(side(a["old"], "basis"), side(a["new"], "basis"))] for a in doc["algorithms"]])
    if doc["libraries"]:
        L += ["", "## %s (%d)" % (t("s_libraries"), len(doc["libraries"])), ""]
        L += _table([t("change"), t("name"), t("version"), t("pqc_capable"), t("status")],
                    [[t("a_" + a["change"]), a["name"], _arrow(side(a["old"], "version"), side(a["new"], "version")),
                      _arrow(yn_s(side(a["old"], "pqc_capable")), yn_s(side(a["new"], "pqc_capable"))),
                      _arrow(t.status(a["old"]["status"]) if a["old"] and a["old"]["status"] else None,
                             t.status(a["new"]["status"]) if a["new"] and a["new"]["status"] else None)]
                     for a in doc["libraries"]])
    L += ["", "---", t("footer", doc["tool_version"]), ""]
    return "\n".join(L)


# ------------------------------------------------------------------------------------------------ Kommandozeile
def _requested_lang(argv):
    for i, a in enumerate(argv):
        if a == "--lang" and i + 1 < len(argv):
            return resolve_lang(argv[i + 1])
        if a.startswith("--lang="):
            return resolve_lang(a.split("=", 1)[1])
    return DEFAULT_LANG


def build_parser(t):
    ap = argparse.ArgumentParser(prog="pqc-inventory diff", description=t("help_desc"))
    ap.add_argument("old", metavar="ALT" if t.lang == "de" else "OLD", help=t("help_old"))
    ap.add_argument("new", metavar="NEU" if t.lang == "de" else "NEW", help=t("help_new"))
    g = ap.add_mutually_exclusive_group()
    g.add_argument("-o", "--out", default=None, help=t("help_out"))
    g.add_argument("--json", action="store_true", help=t("help_json"))
    ap.add_argument("--lang", choices=list(LANGS) + [AUTO], default=DEFAULT_LANG, help=t("help_lang"))
    return ap


def _extract_checked(path, bom):
    """extract() mit Typpruefung: eine formal kaputte BOM ist ein Eingabefehler (Exit 2), nie ein Absturz (Exit 1 =
    Regression). Danach haben alle verglichenen Werte die erwarteten Typen (Zeichenketten bzw. None)."""
    try:
        info, findings, algorithms, libraries = extract(path, bom)
        for d in [info] + [x for coll in (findings, algorithms, libraries) for x in coll.values()]:
            for k, v in d.items():
                if k not in ("attrs", "priority", "priorities", "scan_root") and v is not None and not isinstance(v, str):
                    raise TypeError(k)
        return info, findings, algorithms, libraries
    except (TypeError, AttributeError, KeyError, ValueError, RecursionError):
        raise InputError("err_notcdx", path)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    args = build_parser(_T(_requested_lang(argv))).parse_args(argv)      # Aufruffehler: argparse, Exit-Code 2
    args.lang = resolve_lang(args.lang)
    t = _T(args.lang)
    try:
        old = _extract_checked(*load(args.old))
        new = _extract_checked(*load(args.new))
        doc = compare(old, new)
    except InputError as ex:
        sys.stderr.write("pqc-inventory diff: %s\n" % t(*ex.args))
        return EXIT_ERROR
    rc = EXIT_REGRESSION if doc["summary"]["regressions"] else EXIT_OK
    if args.json:
        sys.stdout.write(to_json(doc))
    elif args.out:
        try:
            os.makedirs(args.out, exist_ok=True)
            paths = (os.path.join(args.out, "diff.md"), os.path.join(args.out, "diff.json"))
            for p, body in zip(paths, (to_markdown(doc, args.lang), to_json(doc))):
                with open(p, "w", encoding="utf-8") as f:
                    f.write(body)
        except OSError as ex:
            sys.stderr.write("pqc-inventory diff: %s: %s\n" % (args.out, ex.strerror or ex))
            return EXIT_ERROR
        s = doc["summary"]
        print(t("console", s["regressions"], s["migrated"], s["improved"], s["added"], s["removed"], s["changed"]))
        for p in paths:
            print("  " + t("written", p))
    else:
        sys.stdout.write(to_markdown(doc, args.lang))
    return rc
