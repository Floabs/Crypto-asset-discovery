"""Flotte: pqc-inventory merge SCAN [SCAN ...]

Fuehrt fertige Scans vieler Hosts (Scan-Ausgabeverzeichnis, CBOM-Datei oder ein Verzeichnis mit Scan-Unterverzeichnissen)
zu einer CycloneDX-1.6-CBOM, einem Flotten-Report und summary.json zusammen. Gleiche Komponenten (gleiche bom-ref, gleicher
Inhalt) erscheinen einmal und nennen die Hosts, auf denen sie gefunden wurden; abweichender Inhalt bleibt je Variante
getrennt. Reine Funktion der Eingaben: kein Zugriff auf den Host, keine Uhrzeit des Laufs, Reihenfolge der Argumente egal.

Exit-Codes wie diff: 0 = keine P1-Fundstelle in der Flotte, 1 = mindestens eine, 2 = Aufruf- oder Eingabefehler.
Entscheidungen: openspec/changes/0010-fleet-scan/design.md.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sys
import uuid

from . import __version__
from .diff import _CTRL, KIND_TEXT, STATUS_SEV, _esc, _when, parse_priority, prio_label
from .i18n import DEFAULT_LANG, LANG_CHOICES, LANGS, Translator, resolve_lang
from .output import GENERATED_NAMES, PRIO_DE, _basis, _st

FORMAT = "pqc-inventory-fleet"
FORMAT_VERSION = 1
EXIT_OK, EXIT_P1, EXIT_ERROR = 0, 1, 2
CBOM = "cbom.cdx.json"
OUTPUTS = (CBOM, "report.md", "summary.json")
FLEET_PROP = "pqcinv:fleet-hosts"
OWN_PROPS = ("pqc:hosts", "pqc:host_count", "pqc:occurrences_omitted", "pqc:used_on_hosts")
# Eigenschaften, die je Host verschieden sind und nicht zur Identitaet gehoeren: (Zusammenfassung, Obergrenze)
USAGE = {"algorithm": {"pqc:found_by": ("union", 50), "pqc:raw_names": ("union", 20)},
         "library": {"pqc:linked_by_binaries": ("sum", None), "pqc:loaded_by_processes": ("union", 30)}}
MAX_OCCURRENCES = 1000          # Fundorte je zusammengefuehrter Komponente (design.md, Entscheidung 5)
MAX_ROWS = 200                  # Zeilen je Prioritaet im Report (design.md, Entscheidung 8)
PRIOS = ("P1", "P2", "P3", "P4", "OK")
UUID_NS = uuid.UUID("6f1c3c52-7d0e-5a4b-9a51-0e6a1f2b0010")

E_MISSING = "Datei oder Verzeichnis nicht gefunden: %s"
E_NOSCANS = "Keine Scans in %s (weder cbom.cdx.json noch Unterverzeichnisse mit cbom.cdx.json)"
E_JSON = "Keine gueltige JSON-Datei: %s (%s)"
E_DIR = "Verzeichnis nicht lesbar: %s (%s)"
E_INTERNAL = "Eingaben konnten nicht zusammengefuehrt werden (%s); bitte die Eingabe-CBOMs pruefen"
E_NOTCDX = "Keine CycloneDX-BOM: %s"
E_SHAPE = "Unerwarteter Aufbau der CBOM %s: Feld %s"
E_FOREIGN = "Keine CBOM von pqc-inventory (metadata.tools nennt pqc-inventory nicht): %s"
E_FLEET = "%s ist bereits eine zusammengefuehrte Flotten-CBOM; bitte die einzelnen Scans angeben"
E_OUT_PARENT = ("Das Ausgabeverzeichnis %s ist zugleich das Verzeichnis mit den Scan-Unterverzeichnissen; eine Flotten-CBOM "
                "dort wuerde spaetere Laeufe stoeren. Unterverzeichnis oder anderes Verzeichnis mit -o waehlen")
E_OUT = "Das Ausgabeverzeichnis %s enthaelt die Eingabe %s und wuerde sie ueberschreiben; anderes Verzeichnis mit -o waehlen"


class InputError(Exception):
    pass


# ------------------------------------------------------------------------------------------------ Einlesen
def resolve_inputs(paths, out):
    """Argumente -> [(CBOM-Datei, aus Verzeichnis-Expansion?)]. Ein Verzeichnis ohne cbom.cdx.json wird um seine direkten
    Unterverzeichnisse mit cbom.cdx.json erweitert (nicht rekursiv, sortiert). Dieselbe Datei auf mehreren Wegen zaehlt
    einmal. Das Ausgabeverzeichnis darf keine Eingabe ueberschreiben (design.md, Entscheidung 11)."""
    out_real = os.path.realpath(out)
    outs = {os.path.realpath(os.path.join(out, n)) for n in OUTPUTS}
    found, seen = [], set()
    for p in paths:
        if os.path.isfile(p):
            cands = [(p, False)]
        elif os.path.isdir(p):
            f = os.path.join(p, CBOM)
            if os.path.isfile(f):
                cands = [(f, False)]
            else:
                if os.path.realpath(p) == out_real:
                    raise InputError(E_OUT_PARENT, out)
                try:
                    names = sorted(os.listdir(p))
                except OSError as ex:
                    raise InputError(E_DIR, p, ex.strerror or str(ex))
                cands = [(os.path.join(p, n, CBOM), True) for n in names if os.path.isfile(os.path.join(p, n, CBOM))]
                if not cands:
                    raise InputError(E_NOSCANS, p)
        else:
            raise InputError(E_MISSING, p)
        for f, expanded in cands:
            real = os.path.realpath(f)
            if real in outs:
                # eine frueher in dieses Verzeichnis geschriebene Flotten-CBOM ist die eigene Ausgabe; alles andere waere
                # ein Scan, den die Zusammenfuehrung ueberschreiben wuerde
                if expanded and _own_output(f):
                    continue
                raise InputError(E_OUT, out, f)
            if real not in seen:
                seen.add(real)
                found.append((f, expanded))
    return found


def _own_output(path):
    try:
        return is_fleet(_read(path))
    except (InputError, AttributeError, TypeError, KeyError):
        return False


def _read(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (ValueError, UnicodeDecodeError, RecursionError) as ex:
        raise InputError(E_JSON, path, str(ex)[:200])
    except OSError as ex:
        raise InputError(E_JSON, path, ex.strerror or str(ex))


def _need(path, cond, field):
    if not cond:
        raise InputError(E_SHAPE, path, field)


def _check_props(path, props, field):
    _need(path, props is None or isinstance(props, list), field)
    for i, p in enumerate(props or []):
        _need(path, isinstance(p, dict) and isinstance(p.get("name"), str) and isinstance(p.get("value", ""), str),
              "%s[%d]" % (field, i))


def _props(c):
    out = {}
    for p in c.get("properties") or []:
        out.setdefault(p["name"], p.get("value", ""))
    return out


def _opt_str(path, d, key, field):
    _need(path, d.get(key) is None or isinstance(d.get(key), str), field)
    return d.get(key)


def _tool_version(meta):
    tools = meta.get("tools")
    comps = tools.get("components", []) if isinstance(tools, dict) else (tools if isinstance(tools, list) else [])
    for t in comps if isinstance(comps, list) else []:
        if isinstance(t, dict) and t.get("name") == "pqc-inventory":
            v = t.get("version")
            return v if isinstance(v, str) else ""
    return None


def check(path, bom):
    """Formale Pruefung aller Felder, die die Zusammenfuehrung liest. Fehler -> InputError (Exit 2), nie ein Absturz."""
    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
        raise InputError(E_NOTCDX, path)
    meta = bom.get("metadata", {})
    _need(path, isinstance(meta, dict), "metadata")
    if _tool_version(meta) is None:
        raise InputError(E_FOREIGN, path)
    _opt_str(path, meta, "timestamp", "metadata.timestamp")
    host = meta.get("component", {})
    _need(path, isinstance(host, dict), "metadata.component")
    _opt_str(path, host, "name", "metadata.component.name")
    _opt_str(path, host, "version", "metadata.component.version")
    _check_props(path, host.get("properties"), "metadata.component.properties")
    comps = bom.get("components", [])
    _need(path, isinstance(comps, list), "components")
    for i, c in enumerate(comps):
        f = "components[%d]" % i
        _need(path, isinstance(c, dict), f)
        _need(path, isinstance(c.get("bom-ref"), str) and c["bom-ref"], f + ".bom-ref")
        for k in ("type", "name", "version"):
            _opt_str(path, c, k, "%s.%s" % (f, k))
        _check_props(path, c.get("properties"), f + ".properties")
        cp = c.get("cryptoProperties", {})
        _need(path, isinstance(cp, dict), f + ".cryptoProperties")
        ev = c.get("evidence", {})
        _need(path, isinstance(ev, dict), f + ".evidence")
        occ = ev.get("occurrences", [])
        _need(path, isinstance(occ, list), f + ".evidence.occurrences")
        for j, o in enumerate(occ):
            _need(path, isinstance(o, dict) and isinstance(o.get("location", ""), str),
                  "%s.evidence.occurrences[%d]" % (f, j))
    deps = bom.get("dependencies", [])
    _need(path, isinstance(deps, list), "dependencies")
    for i, d in enumerate(deps):
        f = "dependencies[%d]" % i
        _need(path, isinstance(d, dict) and isinstance(d.get("ref"), str), f)
        for k in ("dependsOn", "provides"):
            v = d.get(k, [])
            _need(path, isinstance(v, list) and all(isinstance(x, str) for x in v), "%s.%s" % (f, k))
    return bom


def is_fleet(bom):
    host = (bom.get("metadata") or {}).get("component") or {}
    return FLEET_PROP in _props(host)


class Scan:
    """Eine eingelesene, gepruefte Host-CBOM."""

    def __init__(self, source, bom):
        self.source = source
        self.bom = bom
        meta = bom.get("metadata") or {}
        host = meta.get("component") or {}
        self.host_props = list(host.get("properties") or [])
        hp = _props(host)
        self.hostname = (host.get("name") or "").strip() or "host"
        self.os = host.get("version") or ""
        self.timestamp = meta.get("timestamp") or ""
        self.tool_version = _tool_version(meta) or ""
        self.serial = bom.get("serialNumber") if isinstance(bom.get("serialNumber"), str) else ""
        root = hp.get("scan:root")
        self.scan_root = None if root is None else root == "true"
        self.scan_target = hp.get("pqcinv:scan-target") or ""
        # Inhaltsgleichheit (design.md, Entscheidung 3): kanonisches JSON, ASCII, damit auch einzelne Surrogates gehen
        self.digest = hashlib.sha256(_canon(bom).encode("ascii")).hexdigest()
        self.label = None


def _canon(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def load_all(inputs):
    """[(Datei, expandiert)] -> ([Scan], Hinweise). Doppelte Eingaben und beim Expandieren gefundene Flotten-CBOMs
    werden uebersprungen und als Hinweis gemeldet; eine ausdruecklich angegebene Flotten-CBOM ist ein Fehler."""
    scans, caveats = [], []
    for path, expanded in inputs:
        bom = check(path, _read(path))
        if is_fleet(bom):
            if not expanded:
                raise InputError(E_FLEET, path)
            caveats.append({"code": "skipped_fleet", "source": path})
            continue
        scans.append(Scan(path, bom))
    scans.sort(key=lambda s: (s.hostname, _sort_time(s.timestamp), s.digest, s.source))
    kept, seen = [], {}
    for s in scans:
        if s.digest in seen:
            caveats.append({"code": "duplicate_input", "source": s.source, "same_as": seen[s.digest].source})
            continue
        seen[s.digest] = s
        kept.append(s)
    used, count = set(), {}
    for s in kept:
        base = _label_base(s.hostname)
        count[base] = count.get(base, 0) + 1
        n = count[base]
        label = base if n == 1 else "%s#%d" % (base, n)
        while label in used:
            n += 1
            label = "%s#%d" % (base, n)
        used.add(label)
        s.label = label
    for base in sorted(h for h, n in count.items() if n > 1):
        caveats.append({"code": "same_hostname", "hostname": base,
                        "labels": [s.label for s in kept if _label_base(s.hostname) == base]})
    return kept, caveats


def _label_base(hostname):
    """Host-Label fuer bom-refs, Fundorte (label:/pfad) und pqc:hosts: nur Zeichen aus Hostnamen, damit ein Host mit
    dem Namen "evil, db01" oder "x:/pfad" keine fremde Herkunft vortaeuschen kann (Review 0010). Der echte Name bleibt
    der Name der Host-Komponente."""
    label = re.sub(r"[^A-Za-z0-9._-]", "_", hostname)[:253]
    return label or "host"


def _when_safe(ts):
    try:
        return _when(ts)
    except (OverflowError, ValueError):
        return None


def _sort_time(ts):
    t = _when_safe(ts)
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f") if t else "~" + (ts or "")


# ------------------------------------------------------------------------------------------------ Zusammenfuehren
def _is_algorithm(c):
    return (c.get("cryptoProperties") or {}).get("assetType") == "algorithm"


def _category(c):
    if c.get("type") == "library":
        return "library"
    return "algorithm" if _is_algorithm(c) else "finding"


def _worst(forms):
    """Algorithmus-Form mit dem schlechtesten Status; bei Gleichstand die auf den meisten Hosts, dann die des ersten
    Hosts. So kann ein einzelner Host mit gleichem Status nicht Name oder Basis fuer die ganze Flotte setzen."""
    return max(forms.values(), key=lambda f: (STATUS_SEV.get(_props(f["body"]).get("pqc:status") or "unknown", 2),
                                              f["hosts"], -f["first"]))["body"]


def merge(scans, caveats, name="fleet"):
    """Gepruefte Scans -> (CBOM, Kennzahlen-Dokument). Reine Funktion der Eingaben."""
    variants = {}       # (ref, canon) -> {"comp", "hosts", "occ", "first", "usage"}; fuer Algorithmen canon = None
    algo_forms = {}     # ref -> {canon: comp}
    order = []          # Schluessel in Reihenfolge des ersten Auftretens (Host-Reihenfolge, dann CBOM-Reihenfolge)
    host_keys = {}      # label -> {ref: [Schluessel]}
    for si, s in enumerate(scans):
        keys = host_keys.setdefault(s.label, {})
        for c in s.bom.get("components") or []:
            cat = _category(c)
            spec = USAGE.get(cat, {})
            body = {k: v for k, v in c.items() if k != "evidence"}
            # Nutzung je Host (Fundquellen, linkende Binaries, Plattform) gehoert nicht zur Identitaet: zusammenfassen
            # statt vergleichen (design.md, Entscheidung 4)
            usage = {p["name"]: p.get("value", "") for p in c.get("properties") or [] if p["name"] in spec}
            body["properties"] = [p for p in c.get("properties") or [] if p["name"] not in OWN_PROPS
                                  and p["name"] not in spec]
            if not body["properties"]:
                del body["properties"]
            platform = None
            if cat == "algorithm":
                ap = (body.get("cryptoProperties") or {}).get("algorithmProperties")
                if isinstance(ap, dict) and "implementationPlatform" in ap:
                    platform = ap["implementationPlatform"]
                    ap = {k: v for k, v in ap.items() if k != "implementationPlatform"}
                    body["cryptoProperties"] = dict(body["cryptoProperties"], algorithmProperties=ap)
            # die englische Textschicht (0014, "*_en") ist aus den deutschen Eigenschaften abgeleitet und gehoert
            # nicht zur Identitaet: Scans vor und nach 0014 ergeben dieselbe Variante
            ident = dict(body, properties=[p for p in body.get("properties") or [] if not p["name"].endswith("_en")])
            if not ident["properties"]:
                del ident["properties"]
            canon = _canon(ident)
            ref = c["bom-ref"]
            if cat == "algorithm":
                form = algo_forms.setdefault(ref, {}).setdefault(canon, {"body": body, "hosts": 0, "first": si})
                form["hosts"] += 1
                key = (ref, None)
            else:
                key = (ref, canon)
            v = variants.get(key)
            if v is None:
                v = variants[key] = {"comp": body, "hosts": [], "occ": set(), "first": s.label,
                                     "usage": {k: [] for k in spec}, "used_on": [], "platforms": set(),
                                     "host_set": set()}
                order.append(key)
            if s.label not in v["host_set"]:
                v["host_set"].add(s.label)
                v["hosts"].append(s.label)
            for k, val in usage.items():
                v["usage"][k].append(val)
            if "pqc:found_by" in usage and set(usage["pqc:found_by"].split(", ")) - {"library", ""} \
                    and (not v["used_on"] or v["used_on"][-1] != s.label):
                v["used_on"].append(s.label)
            if platform is not None:
                v["platforms"].add(str(platform))
            for o in (c.get("evidence") or {}).get("occurrences") or []:
                if o.get("location"):
                    v["occ"].add((s.label, o["location"]))
            if key not in keys.setdefault(ref, []):
                keys[ref].append(key)

    conflicts = []
    for ref, forms in sorted(algo_forms.items()):
        v = variants[(ref, None)]
        v["comp"] = _worst(forms)
        if len(forms) > 1:
            conflicts.append(v["comp"].get("name") or ref)
        if v["platforms"]:
            # eine Plattform fuer alle Hosts, sonst "generic" (CycloneDX-1.6-Enum)
            plat = v["platforms"].pop() if len(v["platforms"]) == 1 else "generic"
            cp = v["comp"].get("cryptoProperties")
            ap = cp.get("algorithmProperties") if isinstance(cp, dict) else None
            if isinstance(ap, dict):
                v["comp"] = dict(v["comp"], cryptoProperties=dict(
                    cp, algorithmProperties=dict(ap, implementationPlatform=plat)))
    if conflicts:
        caveats.append({"code": "algorithm_conflict", "names": sorted(conflicts)})
    for key in order:
        v = variants[key]
        extra = []
        for k, (how, cap) in sorted(USAGE.get(_category(v["comp"]), {}).items()):
            vals = v["usage"].get(k) or []
            if not vals:
                continue
            if how == "sum":
                total = sum(int(x) for x in vals if re.fullmatch(r"[0-9]{1,15}", x))
                extra.append({"name": k, "value": str(total)})
            else:
                items = sorted({x for val in vals for x in val.split(", ") if x})
                if items:
                    extra.append({"name": k, "value": ", ".join(items[:cap])})
        if v["used_on"]:
            extra.append({"name": "pqc:used_on_hosts", "value": ", ".join(v["used_on"])})
        if extra:
            v["comp"] = dict(v["comp"], properties=list(v["comp"].get("properties", [])) + extra)

    # bom-refs vergeben (design.md, Entscheidungen 4 und 6): erste Variante behaelt die Original-ref
    used = {ref for ref, _ in order}
    merged_ref, by_ref = {}, {}
    for key in order:
        by_ref.setdefault(key[0], []).append(key)

    last = {}       # base -> letzter vergebener Zaehler (linear statt quadratisch bei vielen gleichen refs)

    def unique(base):
        r, n = base, last.get(base, 1)
        while r in used:
            n += 1
            r = "%s#%d" % (base, n)
        last[base] = n
        used.add(r)
        return r
    for ref, keys in by_ref.items():
        merged_ref[keys[0]] = ref
        for key in keys[1:]:
            merged_ref[key] = unique("%s@%s" % (ref, variants[key]["first"]))
    fleet_ref = unique("fleet")
    host_ref = {s.label: unique("host:" + s.label) for s in scans}

    comps, hosts_comps = [], []
    for s in scans:
        props = [p for p in s.host_props if p["name"] not in ("pqcinv:scan-timestamp", "pqcinv:tool-version",
                                                               "pqcinv:source-serial", "pqcinv:host-label")]
        props += [{"name": k, "value": v} for k, v in (
            ("pqcinv:host-label", s.label if s.label != s.hostname else ""), ("pqcinv:scan-timestamp", s.timestamp),
            ("pqcinv:tool-version", s.tool_version), ("pqcinv:source-serial", s.serial)) if v]
        hc = {"type": "operating-system", "bom-ref": host_ref[s.label], "name": s.hostname}
        if s.os:
            hc["version"] = s.os
        if props:
            hc["properties"] = props
        hosts_comps.append(hc)
    rank = {s.label: i for i, s in enumerate(scans)}
    for key in sorted(order, key=lambda k: merged_ref[k]):
        v = variants[key]
        c = dict(v["comp"])
        c["bom-ref"] = merged_ref[key]
        occ = [x for _, _, x in sorted((rank[h], loc, "%s:%s" % (h, loc)) for h, loc in v["occ"])]
        extra = [{"name": "pqc:hosts", "value": ", ".join(v["hosts"])},
                 {"name": "pqc:host_count", "value": str(len(v["hosts"]))}]
        if len(occ) > MAX_OCCURRENCES:
            extra.append({"name": "pqc:occurrences_omitted", "value": str(len(occ) - MAX_OCCURRENCES)})
            occ = occ[:MAX_OCCURRENCES]
        c["properties"] = list(c.get("properties") or []) + extra
        if occ:
            c["evidence"] = {"occurrences": [{"location": x} for x in occ]}
        comps.append(c)

    # Abhaengigkeiten je Host ueber dessen ref-Zuordnung (design.md, Entscheidung 6)
    def mapped(label, refs):
        keys = host_keys[label]
        return {merged_ref[k] for r in refs for k in keys.get(r, ())}
    deps = {}
    for s in scans:
        for d in s.bom.get("dependencies") or []:
            for src in mapped(s.label, [d["ref"]]):
                e = deps.setdefault(src, {"dependsOn": set(), "provides": set()})
                e["dependsOn"] |= mapped(s.label, d.get("dependsOn") or [])
                e["provides"] |= mapped(s.label, d.get("provides") or [])
    dep_list = [{"ref": fleet_ref, "dependsOn": sorted(host_ref.values())}]
    for s in scans:
        on = {merged_ref[k] for ks in host_keys[s.label].values() for k in ks if k[1] is not None}
        dep_list.append({"ref": host_ref[s.label], "dependsOn": sorted(on)})
    for ref in sorted(deps):
        e = {"ref": ref}
        for k in ("dependsOn", "provides"):
            if deps[ref][k]:
                e[k] = sorted(deps[ref][k])
        if len(e) > 1:
            dep_list.append(e)

    doc = _summary(scans, comps, caveats, name)
    stamps = [(_when_safe(s.timestamp), s.timestamp) for s in scans if _when_safe(s.timestamp)]
    meta = {"lifecycles": [{"phase": "operations"}],
            "tools": {"components": [{"type": "application", "name": "pqc-inventory", "version": __version__,
                                      "description": "Krypto-Inventar/CBOM-Scanner fuer Linux-Hosts (merge)"}]},
            "component": {"type": "platform", "bom-ref": fleet_ref, "name": name,
                          "properties": [{"name": FLEET_PROP, "value": str(len(scans))},
                                         {"name": "pqc:summary", "value": json.dumps(doc["fleet"], sort_keys=True)}]}}
    if stamps:
        meta = dict({"timestamp": max(stamps)[1]}, **meta)
    serial = uuid.uuid5(UUID_NS, ",".join(sorted(s.digest for s in scans)))
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:%s" % serial, "version": 1,
           "metadata": meta, "components": hosts_comps + comps, "dependencies": dep_list}
    return bom, doc


def _prio(c):
    return prio_label(parse_priority(_props(c).get("pqc:priority")))


def _summary(scans, comps, caveats, name):
    """Sprachneutrale Kennzahlen (summary.json) und die Zeilen, aus denen der Report entsteht."""
    hosts = []
    for s in scans:
        by = {p: 0 for p in PRIOS}
        n = 0
        for c in s.bom.get("components") or []:
            if _category(c) == "finding":
                n += 1
                lab = _prio(c)
                if lab:
                    by[lab] += 1
        hosts.append({"label": s.label, "hostname": s.hostname, "os": s.os, "timestamp": s.timestamp,
                      "tool_version": s.tool_version, "scan_root": s.scan_root, "scan_target": s.scan_target,
                      "source": s.source, "findings": n, "by_priority": by})
    findings = [c for c in comps if _category(c) == "finding"]
    by = {p: 0 for p in PRIOS}
    for c in findings:
        lab = _prio(c)
        if lab:
            by[lab] += 1
    versions = sorted({s.tool_version for s in scans})
    if len(versions) > 1:
        caveats.append({"code": "tool_versions", "versions": versions})
    roots = {s.scan_root for s in scans}
    if len(roots) > 1:
        caveats.append({"code": "mixed_root", "without_root": sorted(s.label for s in scans if not s.scan_root)})
    caveats.sort(key=lambda c: _canon(c))
    fleet = {"hosts": len(scans), "findings": len(findings),
             "finding_instances": sum(int(_props(c)["pqc:host_count"]) for c in findings),
             "algorithms": sum(1 for c in comps if _category(c) == "algorithm"),
             "algorithms_in_use": sum(1 for c in comps if _category(c) == "algorithm" and _used_on(c)),
             "libraries": sum(1 for c in comps if _category(c) == "library"),
             "by_priority": by, "hosts_with_p1": sum(1 for h in hosts if h["by_priority"]["P1"])}
    return {"format": FORMAT, "format_version": FORMAT_VERSION, "tool_version": __version__, "name": name,
            "fleet": fleet, "hosts": hosts, "caveats": caveats}


# ------------------------------------------------------------------------------------------------ Report
def _used_on(c):
    v = _props(c).get("pqc:used_on_hosts")
    return v.split(", ") if v else []


def _hosts_cell(c, limit=5, key="pqc:hosts"):
    p = _props(c)
    hosts = p[key].split(", ") if p.get(key) else []
    n = int(p.get("pqc:host_count") or len(hosts)) if key == "pqc:hosts" else len(hosts)
    shown = ", ".join(hosts[:limit])
    return "%d: %s%s" % (n, shown, " +%d" % (n - limit) if n > limit else "")


def _first_location(c):
    occ = (c.get("evidence") or {}).get("occurrences") or []
    if not occ:
        return ""
    loc = occ[0]["location"]
    return loc + (" (+%d)" % (len(occ) - 1) if len(occ) > 1 else "")


def _kind(c):
    ref = c.get("bom-ref", "")
    if c.get("type") == "application":
        return "binary"
    return ref.split(":", 1)[0] if ":" in ref else (c.get("type") or "")


_AUTOLINK = re.compile(r"(?i)(://|www\.)")


def _md(x):
    """_esc aus diff.py plus: keine Hervorhebung (*, _, ~) und keine GFM-Autolinks (http://, www.) aus Werten der
    Eingaben (Review 0010). U+2060 (WORD JOINER) trennt nur unsichtbar."""
    s = _esc(x)
    for a in ("*", "_", "~"):
        s = s.replace(a, "\\" + a)
    return _AUTOLINK.sub(lambda m: "\u2060" + m.group(1)[0] + "\u2060" + m.group(1)[1:], s)


MAX_TRANSLATE = 512


def _tr(t, s):
    """Text aus einer Eingabe-CBOM uebersetzen; ueberlange Werte bleiben, wie sie sind (die Vorlagen-Regexe von
    Translator.text waeren auf praeparierten Werten sonst sehr langsam, Review 0010)."""
    return t.text(s) if isinstance(s, str) and len(s) <= MAX_TRANSLATE else s


def _table(header, rows):
    out = ["| " + " | ".join(_md(h) for h in header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(_md(x) for x in r) + " |" for r in rows]
    return out


def fleet_rank(c):
    p = _props(c)
    prio = parse_priority(p.get("pqc:priority"))
    return (prio if prio else 9, -int(p.get("pqc:host_count") or 0),
            -STATUS_SEV.get(p.get("pqc:status") or "unknown", 2), _kind(c), c.get("name") or "", c["bom-ref"])


def to_markdown(bom, doc, lang=DEFAULT_LANG):
    t = Translator(lang)
    kinds = KIND_TEXT.get(lang, KIND_TEXT["de"])
    f = doc["fleet"]
    yn = lambda v: "-" if v is None else t("ja") if v else t("nein")
    L = [t("# Krypto-Inventar der Flotte – %s", _md(doc["name"])), ""]
    L += _table([t("Eigenschaft"), t("Wert")], [
        [t("Hosts"), f["hosts"]], [t("Fundstellen (eindeutig)"), f["findings"]],
        [t("Fundstellen auf allen Hosts zusammen"), f["finding_instances"]],
        [t("Hosts mit P1-Fundstellen"), f["hosts_with_p1"]], [t("Verfahren in Verwendung"), f["algorithms_in_use"]],
        [t("Verfahren insgesamt (inkl. nur von Bibliotheken angeboten)"), f["algorithms"]],
        [t("Bibliotheken (je Version)"), f["libraries"]], [t("Werkzeug"), "pqc-inventory %s (merge)" % doc["tool_version"]]])
    L += ["", t("**%d P1-Fundstelle(n)** in der Flotte - Exit-Code 1.", f["by_priority"]["P1"]) if f["by_priority"]["P1"]
          else t("**Keine P1-Fundstelle** in der Flotte - Exit-Code 0.")]
    if doc["caveats"]:
        L += ["", "## " + t("Einschraenkungen"), ""]
        for c in doc["caveats"]:
            L.append("- " + _caveat(t, c))
    L += ["", "## " + t("Hosts"), ""]
    L += _table([t("Host"), t("Betriebssystem"), t("Scan-Zeitpunkt"), "pqc-inventory", t("Als root gescannt"),
                 t("Fundstellen")] + list(PRIOS[:4]) + [t("Quelle")],
                [[h["label"], h["os"], h["timestamp"], h["tool_version"], yn(h["scan_root"]), h["findings"]] +
                 [h["by_priority"][p] for p in PRIOS[:4]] + [h["source"]] for h in doc["hosts"]])
    L += ["", "## " + t("Prioritaeten der Flotte"), "",
          t("Sortiert nach Prioritaet, dann nach der Zahl der betroffenen Hosts: eine Massnahme an einer Fundstelle, die "
            "auf vielen Hosts vorkommt, wirkt auf allen diesen Hosts.")]
    findings = sorted((c for c in bom["components"] if _category(c) == "finding" and c.get("type") != "operating-system"),
                      key=fleet_rank)
    any_rows = False
    for p in (1, 2, 3, 4):
        rows = [c for c in findings if parse_priority(_props(c).get("pqc:priority")) == p]
        if not rows:
            continue
        any_rows = True
        L += ["", "### %s (%d)" % (t.text(PRIO_DE[p]), len(rows)), ""]
        L += _table([t("Hosts"), t("Status"), t("Art"), t("Name"), t("Ort"), t("Begruendung")],
                    [[_hosts_cell(c), _st(_props(c).get("pqc:status") or "unknown", t), kinds.get(_kind(c), _kind(c)),
                      _tr(t, c.get("name")) if _kind(c) in GENERATED_NAMES else c.get("name"), _first_location(c),
                      _tr(t, _props(c).get("pqc:priority_reason") or "")] for c in rows[:MAX_ROWS]])
        if len(rows) > MAX_ROWS:
            L += ["", t("%s von %s Fundstellen angezeigt", MAX_ROWS, len(rows))]
    if not any_rows:
        L += ["", t("Keine Fundstellen mit Prioritaet P1 bis P4.")]
    algos = sorted((c for c in bom["components"] if _category(c) == "algorithm"),
                   key=lambda c: (-STATUS_SEV.get(_props(c).get("pqc:status") or "unknown", 2),
                                  -len(_used_on(c)), -int(_props(c).get("pqc:host_count") or 0), c.get("name") or ""))
    used = [c for c in algos if _used_on(c)]
    offered = [c for c in algos if not _used_on(c)]
    for title, rows, hosts in (("Verfahren in Verwendung (Schluessel, Zertifikate, Protokolle, Binaries, Konfigurationen)",
                                used, lambda c: _hosts_cell(c, key="pqc:used_on_hosts")),
                               ("Nur von Bibliotheken angebotene Verfahren", offered, _hosts_cell)):
        if rows:
            L += ["", "## %s (%d)" % (t(title), len(rows)), ""]
            L += _table([t("Verfahren"), t("Status"), t("Basis"), t("Hosts")],
                        [[c.get("name"), _st(_props(c).get("pqc:status") or "unknown", t),
                          _basis(_props(c).get("pqc:math_basis"), t), hosts(c)] for c in rows])
    libs = sorted((c for c in bom["components"] if _category(c) == "library"),
                  key=lambda c: (c.get("name") or "", c.get("version") or "", c["bom-ref"]))
    if libs:
        L += ["", "## %s (%d)" % (t("Bibliotheken in der Flotte"), len(libs)), ""]
        L += _table([t("Bibliothek"), t("Version"), t("PQC-faehig"), t("Hosts")],
                    [[c.get("name"), c.get("version") or "-",
                      {"true": t("ja"), "false": t("nein")}.get(_props(c).get("pqc:pqc_capable"), "-"), _hosts_cell(c)]
                     for c in libs])
    L += ["", "---", t("Erstellt mit pqc-inventory %s (merge). Maschinenlesbar: cbom.cdx.json (CycloneDX 1.6), "
                       "summary.json.", doc["tool_version"]), ""]
    return "\n".join(L)


def _caveat(t, c):
    code = c["code"]
    if code == "duplicate_input":
        return t("Eingabe %s ist identisch mit %s und wurde nur einmal gezaehlt.", _md(c["source"]), _md(c["same_as"]))
    if code == "skipped_fleet":
        return t("%s ist eine zusammengefuehrte Flotten-CBOM und wurde uebersprungen.", _md(c["source"]))
    if code == "same_hostname":
        return t("Mehrere Scans mit dem Hostnamen %s (%s): wiederholte Scans eines Hosts oder geklonte Maschinen. "
                 "Bei wiederholten Scans nur den neuesten angeben.", _md(c["hostname"]),
                 _md(", ".join(c["labels"])))
    if code == "tool_versions":
        return t("Unterschiedliche pqc-inventory-Versionen (%s): Einstufungen koennen sich zwischen Hosts deshalb "
                 "unterscheiden.", _md(", ".join(c["versions"])))
    if code == "mixed_root":
        return t("Nicht alle Hosts wurden als root gescannt (ohne root: %s): dort koennen private Schluessel und "
                 "Konfigurationen fehlen.", _md(", ".join(c["without_root"])))
    if code == "algorithm_conflict":
        return t("Verfahren auf verschiedenen Hosts unterschiedlich eingestuft (%s): die schlechteste Einstufung gilt.",
                 _md(", ".join(c["names"])))
    return _md(code)


# ------------------------------------------------------------------------------------------------ Kommandozeile
def _requested_lang(argv):
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--lang", default=DEFAULT_LANG)
    try:
        lang = pre.parse_known_args(argv)[0].lang
    except SystemExit:
        return DEFAULT_LANG
    lang = resolve_lang(lang)
    return lang if lang in LANGS else DEFAULT_LANG


def build_parser(t):
    ap = argparse.ArgumentParser(
        prog="pqc-inventory merge",
        description=t("Fuehrt fertige Scans mehrerer Hosts zu einer CBOM, einem Flotten-Report und summary.json "
                      "zusammen, ohne etwas zu scannen. Exit-Code 0 = keine P1-Fundstelle, 1 = P1-Fundstellen, "
                      "2 = Fehler."))
    ap.add_argument("scans", nargs="+", metavar="SCAN",
                    help=t("Scan-Ausgabeverzeichnis, cbom.cdx.json eines Scans oder Verzeichnis mit "
                           "Scan-Unterverzeichnissen"))
    ap.add_argument("-o", "--out", default=None,
                    help=t("Ausgabeverzeichnis (Standard: ./pqc-inventory-fleet-<datum>)"))
    ap.add_argument("--name", default="fleet", help=t("Name der Flotte in CBOM und Report (Standard: fleet)"))
    ap.add_argument("--lang", choices=list(LANG_CHOICES), default=DEFAULT_LANG,
                    help=t("Sprache von report.md (Standard: de; auto = aus der Umgebung, sonst en); CBOM und "
                           "summary.json sind sprachneutral"))
    return ap


def _err(msg):
    """Meldung auf stderr ohne Steuerzeichen (Verzeichnisnamen aus der Expansion sind Eingabedaten)."""
    sys.stderr.write("pqc-inventory merge: %s\n" % _CTRL.sub("?", msg))


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    args = build_parser(Translator(_requested_lang(argv))).parse_args(argv)      # Aufruffehler: argparse, Exit-Code 2
    args.lang = resolve_lang(args.lang)
    t = Translator(args.lang)
    out = args.out or "pqc-inventory-fleet-%s" % datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    try:
        scans, caveats = load_all(resolve_inputs(args.scans, out))
        bom, doc = merge(scans, caveats, args.name)
        report = to_markdown(bom, doc, args.lang)
    except InputError as ex:
        _err(t(*ex.args))
        return EXIT_ERROR
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError) as ex:
        # Rueckhalt: eine praeparierte Eingabe darf nie einen Traceback und nie Exit 1 (= P1) ausloesen
        _err(t(E_INTERNAL, "%s: %s" % (type(ex).__name__, str(ex)[:200])))
        return EXIT_ERROR
    try:
        os.makedirs(out, exist_ok=True)
        bodies = {CBOM: json.dumps(bom, indent=2, ensure_ascii=False) + "\n",
                  "report.md": report,
                  "summary.json": json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"}
        for n in OUTPUTS:
            with open(os.path.join(out, n), "w", encoding="utf-8", errors="replace") as fh:
                fh.write(bodies[n])
    except OSError as ex:
        _err("%s: %s" % (out, ex.strerror or ex))
        return EXIT_ERROR
    fl = doc["fleet"]
    print(t("%d Host(s), %d Fundstellen (%d auf allen Hosts zusammen), P1: %d", fl["hosts"], fl["findings"],
            fl["finding_instances"], fl["by_priority"]["P1"]))
    for n in OUTPUTS:
        print("  " + os.path.join(out, n))
    return EXIT_P1 if fl["by_priority"]["P1"] else EXIT_OK
