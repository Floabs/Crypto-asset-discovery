"""Priorisierung, CycloneDX-1.6-CBOM, Markdown-Report, CSV."""
import csv
import datetime
import json
import os
import re
import uuid

from . import __version__
from .classify import BASIS_DE, LATTICE_STRUCTURED, PQ_BASES, STATUS_DE, classify, worst
from .scanners.keys import is_repo_keyring

PRIO_DE = {1: "P1 kritisch", 2: "P2 hoch", 3: "P3 mittel", 4: "P4 niedrig", 0: "OK"}

WHY_LATTICE_LEVEL = ("gitterbasierte PQC unter hoechster Stufe - Reserve wegen Gitter-Ergebnissen 2026-11: "
                     "ML-KEM-1024/ML-DSA-87 bzw. Krypto-Agilitaet einplanen")
WHY_LATTICE_LONGLIVED = ("langlebige Signatur nur gitterbasiert - fuer Vertrauensanker/Firmware hashbasierte "
                         "Alternative (SLH-DSA, LMS/XMSS) bzw. Hybrid mit anderer Basis pruefen")


def pq_bases(cl):
    """PQC-Basen (gitter/hash/code) der eingestuften Verfahren einer Fundstelle, sortiert."""
    return sorted({c["basis"] for c in cl if c.get("basis") in PQ_BASES})


def lattice_below_max(cl):
    """True, wenn ein reines (nicht hybrides) strukturiertes Gitterverfahren unter NIST-Level 5 genutzt wird."""
    return any(c["status"] == "safe" and c.get("basis") in LATTICE_STRUCTURED and c["nist_level"] < 5 for c in cl)


# ---------------------------------------------------------------- Priorisierung
def prioritize(ctx):
    inv = ctx.inv
    for a in inv.assets:
        if not a.get("status"):
            cls = [classify(x)["status"] for x in a.get("algorithms", []) if classify(x)]
            a["status"] = worst(cls) if cls else "unknown"
        p, why = 0, ""
        st = a.get("status", "unknown")
        k = a["kind"]
        flags = a.get("flags", [])
        cl = [classify(x) for x in a.get("algorithms", []) if classify(x)]
        cnsa_gap = any(c["status"] == "safe" and not c["cnsa2"] for c in cl)
        a["pq_basis"] = pq_bases(cl)
        lat_low = lattice_below_max(cl)
        gap_why = WHY_LATTICE_LEVEL if lat_low else None
        path = a.get("path") or ""
        trust_anchor = a.get("ca_store") or (k == "keystore" and re.search(r"cacerts|truststore", path)) or \
            (k == "public-key" and (a.get("role") == "bekannter SSH-Server" or is_repo_keyring(path)))
        if a.get("test_material") and st != "safe" and k != "secret":
            p, why = 4, "Test-/Beispielmaterial aus Softwarepaket (nicht produktiv, ggf. entfernen)"
        elif trust_anchor and st in ("broken", "vulnerable", "legacy"):
            p, why = 4, "Vertrauensanker/Keyring - Migration durch CA bzw. Distribution"
        elif k == "binary":
            # Konstanten belegen eine Implementierung, nicht deren Nutzung -> nie P1
            if st == "vulnerable" or any(c["status"] == "vulnerable" for c in cl):
                p, why = 2, "eigene/eingebettete Public-Key-Krypto - nur durch Hersteller/Neubau migrierbar"
            elif st in ("broken", "legacy"):
                p, why = 3, "eigene/eingebettete Implementierung veralteter Verfahren (MD5/SHA-1/DES ...)"
            elif cnsa_gap:
                p, why = 4, gap_why or "eigene/eingebettete symmetrische Krypto/Hashes"
        elif k == "secret":
            ww = a.get("file", {}).get("world_readable")
            p, why = (4, "Secret in Test-/Beispieldatei") if a.get("test_material") else (2, "Secret im Klartext, weltlesbar") if ww else (3, "Secret im Klartext")
        elif any("weltlesbar" in f for f in flags):
            p, why = 1, "privater Schluessel fuer alle Benutzer lesbar"
        elif st == "broken":
            exposed = a.get("exposed") or k in ("certificate", "private-key") and a.get("used_by")
            p, why = (1, "klassisch gebrochenes Verfahren in Verwendung") if exposed or k != "protocol" else \
                (2, "klassisch gebrochenes Verfahren aktiviert (nicht bevorzugt / Dienst nicht aktiv)")
        elif k == "protocol":
            ks = a.get("kex_status")
            if ks in ("vulnerable", "broken"):
                if a.get("exposed") or a.get("extra", {}).get("source") == "Live-Handshake":
                    p, why = 1, "Schluesselaustausch ohne PQC an erreichbarem Dienst (Harvest-now-decrypt-later)"
                else:
                    p, why = 2, "Schluesselaustausch ohne PQC (Harvest-now-decrypt-later)"
            elif st in ("vulnerable",):
                p, why = 3, "Schluesselaustausch PQ-Hybrid, Authentisierung noch klassisch (RSA/ECC)"
            elif cnsa_gap:
                p, why = 4, gap_why or "nicht CNSA-2.0-konform (AES-256/SHA-384 verlangt)"
        elif k == "certificate":
            if st in ("vulnerable",):
                if a.get("ca_store"):
                    p, why = 4, "Vertrauensanker im CA-Store - Migration durch CA/Distribution"
                elif (a.get("not_after") or "") > "2030-12-31":
                    p, why = 2, "quantum-unsicheres Zertifikat mit Gueltigkeit ueber 2030"
                else:
                    p, why = 3, "quantum-unsicheres Zertifikat (bei Erneuerung migrieren)"
            elif st in ("safe", "hybrid") and (a.get("ca_store") or (a.get("not_after") or "") > "2035-12-31"):
                sig = classify(a.get("signature_algorithm") or "")
                if sig and sig.get("basis") in LATTICE_STRUCTURED:
                    p, why = 4, WHY_LATTICE_LONGLIVED
        elif k in ("private-key", "dh-parameters", "csr"):
            if st == "vulnerable":
                user_key = path.startswith(("/home/", "/root/")) or any(u.startswith(("Benutzer", "ssh (Client)"))
                                                                         for u in a.get("used_by", []))
                p, why = (2, "quantum-unsicherer Schluessel eines Dienstes") if a.get("used_by") and not user_key \
                    else (3, "quantum-unsicherer Benutzer-/sonstiger Schluessel")
        elif k == "public-key":
            if st == "vulnerable":
                p, why = 4 if a.get("role") == "bekannter SSH-Server" or is_repo_keyring(a.get("path")) else 3, "quantum-unsicherer oeffentlicher Schluessel"
        elif k in ("config", "keystore"):
            if st == "vulnerable":
                p, why = 3, "quantum-unsicheres Verfahren konfiguriert"
            elif st == "legacy" or cnsa_gap:
                p, why = 4, gap_why or "veraltet bzw. nicht CNSA-2.0-konform"
        if p == 0 and st == "legacy":
            p, why = 4, "veraltetes Verfahren"
        if p == 0 and lat_low and not a.get("test_material"):
            p, why = 4, WHY_LATTICE_LEVEL
        a["priority"], a["priority_reason"] = p, why
    # Bibliotheken: PQC-Faehigkeit
    for name, d in inv.libraries.items():
        algs = set(d.get("algorithms", set())) | set(d.get("symbol_algorithms", set()))
        cls = [classify(x) for x in algs if classify(x)]
        d["pqc_capable"] = any(c.get("basis") in PQ_BASES for c in cls)
        d["pq_basis"] = pq_bases(cls)
        d["status"] = worst([c["status"] for c in cls]) if cls else "unknown"


def status_of_alg(name):
    c = classify(name)
    return c["status"] if c else "unknown"


# -------------------------------------------------------------------- CycloneDX
FUNC = {"signature": ["sign", "verify"], "kem": ["encapsulate", "decapsulate"], "key-agree": ["keygen", "keyderive"],
        "pke": ["encrypt", "decrypt", "sign", "verify"], "hash": ["digest"], "mac": ["tag"],
        "block-cipher": ["encrypt", "decrypt"], "stream-cipher": ["encrypt", "decrypt"], "ae": ["encrypt", "decrypt"],
        "kdf": ["keyderive"], "xof": ["digest"], "drbg": ["generate"]}
MODES = ("cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr")


def _props(d):
    return [{"name": k, "value": str(v)} for k, v in d.items() if v not in (None, "", [], {}, set())]


def _occ(paths):
    paths = [p for p in paths if p]
    return {"occurrences": [{"location": p} for p in sorted(set(paths))[:200]]} if paths else None


def build_cbom(ctx):
    inv = ctx.inv
    host = inv.system.get("hostname", "host")
    arch = inv.system.get("pkg_arch", "")
    distro = inv.system.get("os_id", "linux")
    comps, deps = [], []
    # --- Algorithmen
    for name, a in sorted(inv.algorithms.items()):
        mode = next((m for m in MODES if name.lower().endswith("-" + m)), None)
        ap = {"primitive": a["primitive"], "executionEnvironment": "software-plain-ram",
              "implementationPlatform": inv.system.get("machine", "unknown"), "certificationLevel": ["none"],
              "cryptoFunctions": FUNC.get(a["primitive"], ["unknown"]), "nistQuantumSecurityLevel": a["nist_level"]}
        m = re.search(r"-(P\d{3}|secp256k1|brainpoolP\d+r1)$", name)
        if m:
            ap["curve"] = m.group(1).replace("P", "secp", 1) + "r1" if m.group(1).startswith("P") else m.group(1)
        if mode:
            ap["mode"] = mode
        ps = re.search(r"-(\d{3,4})(?:-|$)", name)
        if ps:
            ap["parameterSetIdentifier"] = ps.group(1)
        if a.get("classical_bits"):
            ap["classicalSecurityLevel"] = a["classical_bits"]
        c = {"type": "cryptographic-asset", "bom-ref": "algo:" + name, "name": name,
             "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": ap},
             "properties": _props({"pqc:status": a["status"], "pqc:status_de": STATUS_DE[a["status"]],
                                   "pqc:threat": a["threat"], "pqc:cnsa2_compliant": str(a["cnsa2"]).lower(),
                                   "pqc:recommendation": a["recommendation"],
                                   "pqc:math_basis": a.get("basis"), "pqc:advisory": a.get("advisory"),
                                   "pqc:found_by": ", ".join(sorted(a["sources"])),
                                   "pqc:raw_names": ", ".join(sorted(a["raw_names"])[:20])})}
        ev = _occ(a["occurrences"])
        if ev:
            c["evidence"] = ev
        comps.append(c)
    # --- Bibliotheken
    for name, d in sorted(inv.libraries.items()):
        ref = "lib:" + re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-").lower()
        d["ref"] = ref
        vers = d.get("versions", {}) or {}
        pkg, ver = next(iter(sorted(vers.items())), ("", ""))
        c = {"type": "library", "bom-ref": ref, "name": name}
        if ver:
            c["version"] = ver
        if pkg and d.get("ecosystem") != "language":
            c["purl"] = ctx.pkgdb.purl(pkg, distro, arch)
        c["properties"] = _props({"pqc:status": d.get("status"), "pqc:pqc_capable": str(d.get("pqc_capable")).lower(),
                                  "pqc:packages": ", ".join("%s=%s" % kv for kv in sorted(vers.items())),
                                  "pqc:linked_by_binaries": len(d.get("users", ())),
                                  "pqc:loaded_by_processes": ", ".join(sorted(d.get("running", ()))[:30]),
                                  "pqc:probe": d.get("probe")})
        ev = _occ(d.get("paths", []))
        if ev:
            c["evidence"] = ev
        comps.append(c)
        provides = sorted({"algo:" + classify(x)["name"] for x in set(d.get("algorithms", ())) |
                           set(d.get("symbol_algorithms", ())) if classify(x)} & {x["bom-ref"] for x in comps})
        if provides:
            deps.append({"ref": ref, "provides": provides})
    algo_refs = {"algo:" + n for n in inv.algorithms}

    def arefs(a):
        return sorted({"algo:" + classify(x)["name"] for x in a.get("algorithms", []) if classify(x)} & algo_refs)
    # --- Fundstellen
    for a in inv.assets:
        k = a["kind"]
        base_props = {"pqc:status": a.get("status"), "pqc:status_de": STATUS_DE.get(a.get("status"), ""),
                      "pqc:priority": PRIO_DE.get(a.get("priority", 0)), "pqc:priority_reason": a.get("priority_reason"),
                      "pqc:flags": "; ".join(a.get("flags", [])), "pqc:used_by": ", ".join(a.get("used_by", []) or []),
                      "pqc:purpose": a.get("purpose"), "pqc:package": a.get("package"),
                      "pqc:pq_basis": ", ".join(a.get("pq_basis") or []),
                      "pqc:file_owner": "%s:%s %s" % (a["file"]["owner"], a["file"]["group"], a["file"]["mode"])
                      if a.get("file") else ""}
        ev = _occ([a.get("path")] + a.get("also_at", []))
        if k == "certificate":
            cp = {"subjectName": a["subject"], "issuerName": a["issuer"], "certificateFormat": "X.509"}
            if a.get("not_before"):
                cp["notValidBefore"] = a["not_before"]
            if a.get("not_after"):
                cp["notValidAfter"] = a["not_after"]
            sig = classify(a.get("signature_algorithm") or "")
            key = classify(a.get("key_algorithm") or "")
            if sig and "algo:" + sig["name"] in algo_refs:
                cp["signatureAlgorithmRef"] = "algo:" + sig["name"]
            if key and "algo:" + key["name"] in algo_refs:
                cp["subjectPublicKeyRef"] = "algo:" + key["name"]
            c = {"type": "cryptographic-asset", "bom-ref": a["ref"], "name": a["name"],
                 "cryptoProperties": {"assetType": "certificate", "certificateProperties": cp},
                 "properties": _props(dict(base_props, **{"pqc:sha256_fingerprint": a["fingerprint_sha256"],
                                                          "pqc:key": "%s" % a.get("key_algorithm"),
                                                          "pqc:signature_algorithm": a.get("signature_algorithm"),
                                                          "pqc:is_ca": str(a.get("is_ca")).lower(),
                                                          "pqc:ca_store": str(a.get("ca_store")).lower(),
                                                          "pqc:spki_sha256": a.get("spki")}))}
        elif k in ("private-key", "public-key", "dh-parameters", "csr"):
            rp = {"type": {"private-key": "private-key", "public-key": "public-key"}.get(k, "other"),
                  "format": a.get("format", "")}
            if a.get("key_bits"):
                rp["size"] = int(a["key_bits"])
            r = arefs(a)
            if r:
                rp["algorithmRef"] = r[0]
            if a.get("spki"):
                rp["id"] = a["spki"]
            if a.get("expires"):
                rp["expirationDate"] = a["expires"] + "T00:00:00Z"
            c = {"type": "cryptographic-asset", "bom-ref": a["ref"], "name": a["name"],
                 "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": rp},
                 "properties": _props(dict(base_props, **{"pqc:key_algorithm": a.get("key_algorithm"),
                                                          "pqc:encrypted": a.get("encrypted"), "pqc:role": a.get("role")}))}
        elif k == "protocol":
            ptype = a.get("protocol") if a.get("protocol") in ("tls", "ssh", "ipsec", "ike") else "other"
            suites = [{"name": s, "algorithms": sorted({"algo:" + classify(x)["name"] for x in
                                                        __import__("pqcinv.classify", fromlist=["x"]).split_suite(s)
                                                        if classify(x)} & algo_refs)} for s in a.get("suites", [])[:100]]
            pp = {"type": ptype}
            v = a.get("extra", {}).get("version")
            if v:
                pp["version"] = re.sub(r"^TLSv?", "", v)
            if suites:
                pp["cipherSuites"] = suites
            pp["cryptoRefArray"] = arefs(a)
            c = {"type": "cryptographic-asset", "bom-ref": a["ref"], "name": a["name"],
                 "cryptoProperties": {"assetType": "protocol", "protocolProperties": pp},
                 "properties": _props(dict(base_props, **{"pqc:kex_status": a.get("kex_status"),
                                                          "pqc:kex": ",".join(a.get("kex", [])),
                                                          "pqc:authentication": ",".join(a.get("authentication", [])),
                                                          "pqc:ciphers": ",".join(a.get("ciphers", [])),
                                                          "pqc:macs": ",".join(a.get("macs", [])),
                                                          "pqc:service": a.get("service"),
                                                          "pqc:exposed": str(a.get("exposed")).lower(),
                                                          "pqc:details": json.dumps(a.get("extra", {}), default=list)[:2000]}))}
        elif k == "binary":
            c = {"type": "application", "bom-ref": a["ref"], "name": a["name"],
                 "properties": _props(dict(base_props, **{"pqc:detection": a.get("detail"),
                                                          "pqc:crypto_constants": ", ".join(a.get("constants", [])),
                                                          "pqc:embedded_libraries": ", ".join(a.get("embedded", [])),
                                                          "pqc:linked_crypto_libraries": ", ".join(a.get("linked", [])),
                                                          "pqc:language": a.get("language")}))}
        elif k == "secret":
            c = {"type": "cryptographic-asset", "bom-ref": a["ref"], "name": a["name"],
                 "cryptoProperties": {"assetType": "related-crypto-material",
                                      "relatedCryptoMaterialProperties": {"type": "credential" if "Passwort" not in a["name"]
                                                                          else "password"}},
                 "properties": _props(dict(base_props, **{"pqc:line": a.get("line"), "pqc:rule": a.get("rule"),
                                                          "pqc:hint": a.get("hint"), "pqc:tool": a.get("tool")}))}
        else:   # config, keystore
            c = {"type": "cryptographic-asset", "bom-ref": a["ref"], "name": a["name"],
                 "cryptoProperties": {"assetType": "related-crypto-material",
                                      "relatedCryptoMaterialProperties": {"type": "other", "format": a.get("format", a.get("protocol", ""))}},
                 "properties": _props(dict(base_props, **{"pqc:details": a.get("details"),
                                                          "pqc:protection": a.get("protection"),
                                                          "pqc:service": a.get("service")}))}
        if ev:
            c["evidence"] = ev
        comps.append(c)
        r = arefs(a)
        if k == "binary":
            r += [inv.libraries[l]["ref"] for l in a.get("linked", []) if l in inv.libraries]
        if r:
            deps.append({"ref": a["ref"], "dependsOn": sorted(set(r))})
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:%s" % uuid.uuid4(), "version": 1,
        "metadata": {
            "timestamp": ctx.started.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "lifecycles": [{"phase": "operations"}],
            "tools": {"components": [{"type": "application", "name": "pqc-inventory", "version": __version__,
                                      "description": "Krypto-Inventar/CBOM-Scanner fuer Linux-Hosts"}] +
                      [{"type": "application", "name": t, "version": v} for t, v in ctx.inv.system.get("tools", {}).items()]},
            "component": {"type": "operating-system", "bom-ref": "host", "name": host,
                          "version": inv.system.get("os_pretty", ""),
                          "properties": _props({"kernel": inv.system.get("kernel"), "arch": inv.system.get("machine"),
                                                "os:id": inv.system.get("os_id"),
                                                "os:family": inv.system.get("os_family"),
                                                "os:package-db": inv.system.get("package_db"),
                                                "scan:root": str(ctx.is_root).lower(),
                                                "pqcinv:scan-target": "host" if getattr(ctx, "live", True) else "rootfs"})},
            "properties": _props({"pqc:summary": json.dumps(summary(ctx))})},
        "components": comps,
        "dependencies": [{"ref": "host", "dependsOn": [c["bom-ref"] for c in comps if c["type"] in ("library", "application")]}] + deps,
    }
    return bom


# ------------------------------------------------------------------- Kennzahlen
def summary(ctx):
    inv = ctx.inv
    by_status, by_prio, by_kind = {}, {}, {}
    for a in inv.assets:
        by_status[a.get("status", "unknown")] = by_status.get(a.get("status", "unknown"), 0) + 1
        by_prio[a.get("priority", 0)] = by_prio.get(a.get("priority", 0), 0) + 1
        by_kind[a["kind"]] = by_kind.get(a["kind"], 0) + 1
    by_basis = {}
    for a in inv.assets:
        for b in a.get("pq_basis") or []:
            by_basis[b] = by_basis.get(b, 0) + 1
    return {"assets": len(inv.assets), "algorithms": len(inv.algorithms), "libraries": len(inv.libraries),
            "by_status": by_status, "by_pq_basis": by_basis, "by_priority": {PRIO_DE[k]: v for k, v in sorted(by_prio.items())},
            "by_kind": by_kind}


# --------------------------------------------------------------------- Report
def _t(rows, header):
    def esc(x):
        return str("" if x is None else x).replace("|", "\\|").replace("\n", " ")
    out = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(esc(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def _short(p, n=70):
    return p if len(p) <= n else p[:25] + "..." + p[-(n - 28):]


def _st(s):
    icon = {"broken": "⛔", "vulnerable": "🔴", "legacy": "🟠", "hybrid": "🟢", "safe": "🟢", "unknown": "⚪"}.get(s, "⚪")
    return "%s %s" % (icon, STATUS_DE.get(s, s))


def build_report(ctx, cbom_name):
    inv, sysi = ctx.inv, ctx.inv.system
    s = summary(ctx)
    A = lambda kind: [a for a in inv.assets if a["kind"] == kind]
    dur = (datetime.datetime.now(datetime.timezone.utc) - ctx.started).total_seconds()
    L = []
    L.append("# Krypto-Inventar (CBOM) – %s\n" % sysi.get("hostname", ""))
    L.append(_t([("Host", sysi.get("hostname")), ("Betriebssystem", sysi.get("os_pretty")),
                 ("Kernel / Architektur", "%s / %s" % (sysi.get("kernel"), sysi.get("machine"))),
                 ("Scan-Zeitpunkt (UTC)", ctx.started.strftime("%Y-%m-%d %H:%M:%S")),
                 ("Scan-Ziel", "laufender Host" if getattr(ctx, "live", True) else
                  "entpacktes Image / Root-Dateisystem (offline, nicht ausgefuehrt)"),
                 ("Dauer", "%d s" % dur), ("Ausgefuehrt als", "root" if ctx.is_root else "Benutzer (eingeschraenkt)"),
                 ("Werkzeug", "pqc-inventory %s" % __version__), ("CBOM", "`%s` (CycloneDX 1.6)" % cbom_name),
                 ("OpenSSL", sysi.get("openssl_version", "-")), ("OpenSSH", sysi.get("openssh_version", "-")),
                 ("Secret-Scanner", sysi.get("secret_tool", "-"))], ["Eigenschaft", "Wert"]))

    # 1 Zusammenfassung
    L.append("\n## 1. Zusammenfassung\n")
    nv = sum(v for k, v in s["by_status"].items() if k in ("vulnerable", "broken"))
    L.append("Es wurden **%d Fundstellen**, **%d unterschiedliche Verfahren** und **%d Krypto-Bibliotheken** erfasst. "
             "**%d Fundstellen** verwenden quantum-unsichere oder bereits klassisch gebrochene Verfahren.\n"
             % (s["assets"], s["algorithms"], s["libraries"], nv))
    L.append(_t([(_st(k), v) for k, v in sorted(s["by_status"].items(), key=lambda kv: ["broken", "vulnerable", "legacy",
                                                                                           "unknown", "hybrid", "safe"].index(kv[0]))],
                ["Status", "Fundstellen"]))
    L.append("")
    L.append(_t([(k, v) for k, v in s["by_priority"].items()], ["Prioritaet", "Fundstellen"]))
    L.append("\n**PQC-Bereitschaft der Plattform**\n")
    ossl_pq = sysi.get("openssl_pqc")
    ssh_sup = sysi.get("openssh_supported", [])
    ssh_pq = [x for x in ssh_sup if status_of_alg(x) == "hybrid"]
    L.append("- OpenSSL: %s" % ("unterstuetzt ML-KEM/ML-DSA (PQC vorhanden)" if ossl_pq else
                                 "**keine PQC-Verfahren** verfuegbar - OpenSSL >= 3.5 oder oqs-provider noetig"))
    L.append("- OpenSSH: %s" % ("PQ-Hybrid-Schluesselaustausch verfuegbar (%s)" % ", ".join(ssh_pq) if ssh_pq else
                                 "kein PQ-Hybrid-Schluesselaustausch (OpenSSH >= 9.0 fuer sntrup761, >= 9.9 fuer ML-KEM)"))
    pqlibs = [n for n, d in inv.libraries.items() if d.get("pqc_capable")]
    L.append("- Bibliotheken mit PQC-Verfahren: %s" % (", ".join(sorted(pqlibs)) or "**keine**"))
    if sysi.get("crypto_policy"):
        L.append("- System-Crypto-Policy: %s" % sysi["crypto_policy"])
    L.extend(pqc_trust_section(inv, s))

    # 2 Prioritaeten
    L.append("\n## 2. Migrationsprioritaeten\n")
    L.append("Bewertung nach Bedrohung (Shor > Grover), Harvest-now-decrypt-later-Risiko (Schluesselaustausch an "
             "erreichbaren Diensten zuerst), Lebensdauer (Gueltigkeit ueber 2030) und Migrierbarkeit. "
             "Zeitrahmen orientieren sich an NSA CNSA 2.0 (Netzwerkgeraete/Web/Cloud: PQC bevorzugt ab 2025, "
             "ausschliesslich bis 2033) und dem EU-PQC-Fahrplan (Hochrisiko-Systeme bis 2030). Die NSA hat am "
             "2026-12-02 die beschleunigte Umstellung empfohlen; erster Schritt ist genau dieses Inventar.\n")
    for p in (1, 2, 3, 4):
        items = [a for a in inv.assets if a.get("priority") == p]
        if not items:
            continue
        L.append("### %s (%d)\n" % (PRIO_DE[p], len(items)))
        groups = {}
        for a in items:
            groups.setdefault((a["priority_reason"], a["kind"]), []).append(a)
        rows = []
        for (why, kind), lst in sorted(groups.items(), key=lambda kv: -len(kv[1])):
            cand = [classify(x) for a in lst for x in a.get("algorithms", []) if classify(x)]
            cand = [c for c in cand if c["status"] not in ("safe", "hybrid") and c["recommendation"]]
            sev = {"vulnerable": 0, "broken": 1, "legacy": 2}
            rec = []
            for c in sorted(cand, key=lambda c: (sev.get(c["status"], 3), c["primitive"] != "key-agree")):
                parts = c["recommendation"].split("; ")
                r = "%s: %s" % (c["family"], ("sofort ersetzen, dann " + parts[1]) if parts[0].startswith("Sofort")
                                and len(parts) > 1 else parts[0])
                if r not in rec:
                    rec.append(r)
            sample = ", ".join("`%s`" % _short(a.get("path") or a["name"]) for a in lst[:3]) + \
                (" ... (+%d)" % (len(lst) - 3) if len(lst) > 3 else "")
            rows.append((why, kind, len(lst), sample, " / ".join(rec[:2])))
        L.append(_t(rows, ["Befund", "Art", "Anzahl", "Beispiele", "Empfehlung"]))
        L.append("")

    # 3 Verfahren
    L.append("\n## 3. Verfahren\n")
    order = ["broken", "vulnerable", "legacy", "unknown", "hybrid", "safe"]
    used = {n: a for n, a in inv.algorithms.items() if a["sources"] - {"library"}}
    L.append("### 3.1 In Verwendung (Schluessel, Zertifikate, Protokolle, Binaries, Konfigurationen)\n")
    rows = []
    for n, a in sorted(used.items(), key=lambda kv: (order.index(kv[1]["status"]), kv[0])):
        rows.append((n, a["primitive"], _st(a["status"]), _basis(a.get("basis")), a["nist_level"],
                     "ja" if a["cnsa2"] else "nein", len(a["occurrences"]), ", ".join(sorted(a["sources"])),
                     a["recommendation"]))
    L.append(_t(rows, ["Verfahren", "Primitive", "Status", "Basis", "NIST-Level", "CNSA 2.0", "Fundorte", "gefunden in",
                       "Empfehlung"]))
    L.append("\n### 3.2 Von Bibliotheken unterstuetzt (nicht zwingend genutzt)\n")
    sup = {}
    for n, a in inv.algorithms.items():
        if n not in used:
            sup.setdefault(a["status"], []).append(n)
    L.append(_t([(_st(s), len(sup[s]), ", ".join(sorted(sup[s]))) for s in order if s in sup],
                ["Status", "Anzahl", "Verfahren"]))

    # 4 Bibliotheken
    L.append("\n## 4. Kryptographische Bibliotheken\n")
    rows = []
    for n, d in sorted(inv.libraries.items()):
        algs = sorted({classify(x)["name"] for x in set(d.get("algorithms", ())) | set(d.get("symbol_algorithms", ()))
                       if classify(x)})
        vul = [x for x in algs if status_of_alg(x) in ("vulnerable", "broken")]
        rows.append((n, ", ".join("%s %s" % kv for kv in sorted((d.get("versions") or {}).items())) or "-",
                     "<br>".join(sorted(d["paths"])[:3]) + (" ..." if len(d["paths"]) > 3 else ""),
                     len(d.get("users", ())), len(d.get("running", ())),
                     "ja" if d.get("pqc_capable") else "nein", len(algs), ", ".join(vul[:12])))
    L.append(_t(rows, ["Bibliothek", "Paket/Version", "Pfad(e)", "linkende Binaries", "laufende Prozesse", "PQC",
                       "#Verfahren", "davon quantum-unsicher/gebrochen"]))
    L.append("\nVollstaendige Listen: `raw/libs/`, `raw/binaries/linked-crypto.tsv`, `raw/runtime/processes-crypto-libs.txt`.")

    # 5 Binaries
    b = A("binary")
    L.append("\n## 5. Binaries mit eigener oder eingebetteter Kryptographie\n")
    L.append("Erkennung ueber Byte-Signaturen bekannter Konstanten (AES-S-Box, SHA-2-Rundenkonstanten, Ed25519/P-256-"
             "Parameter, ML-KEM/ML-DSA-zetas ...), eingebettete Versionsstrings (OpenSSL, BoringSSL, mbed TLS ...) und "
             "Go-Build-Info. %d ELF-Dateien geprueft. Konstanten sind Indizien, keine Beweise.\n" % sysi.get("elf_scanned", 0))
    rows = [(a["name"], "`%s`" % a["path"], a.get("package") or "-", a["detail"], ", ".join(a.get("constants", []))[:150],
             ", ".join(a.get("embedded", []))[:80], ", ".join(a.get("linked", [])), _st(a["status"]))
            for a in sorted(b, key=lambda a: (a.get("priority") or 9, a["path"]))]
    L.append(_t(rows[:300], ["Binary", "Pfad", "Paket", "Einordnung", "Konstanten", "eingebettet", "linkt", "Status"]))
    if len(rows) > 300:
        L.append("\n... %d weitere in der CBOM." % (len(rows) - 300))

    # 6 Protokolle
    L.append("\n## 6. Protokolle und Konfigurationen\n")
    rows = []
    for a in A("protocol"):
        kex = a.get("kex", [])
        rows.append((a["name"], a.get("service"), "ja" if a.get("exposed") else "nein",
                     ", ".join(kex[:6]) + (" ..." if len(kex) > 6 else ""), _st(a.get("kex_status") or "unknown"),
                     ", ".join(a.get("authentication", [])[:4]), _st(a["status"]), "; ".join(a.get("flags", []))))
    L.append(_t(rows, ["Dienst/Konfiguration", "Programm", "erreichbar", "Schluesselaustausch (Praeferenz)",
                       "Status KEX", "Authentisierung", "Gesamt", "Hinweise"]))
    cfg = A("config") + A("keystore")
    if cfg:
        L.append("")
        L.append(_t([(a["name"], a.get("format") or a.get("protocol"), a.get("path"), a.get("details"), _st(a["status"]))
                     for a in cfg], ["Objekt", "Typ", "Pfad", "Details", "Status"]))

    # 7 Zertifikate
    certs = A("certificate")
    own = [c for c in certs if not c.get("ca_store")]
    store = [c for c in certs if c.get("ca_store")]
    L.append("\n## 7. Zertifikate\n")
    L.append("%d Zertifikate gesamt, davon %d in CA-Stores (Vertrauensanker) und %d sonstige.\n" % (len(certs), len(store), len(own)))
    rows = [(c["name"][:60], c.get("key_algorithm"), c.get("signature_algorithm"), (c.get("not_after") or "")[:10],
             "ja" if c.get("self_signed") else "nein", "`%s`" % c["path"], ", ".join(c.get("used_by", []))[:80] or "-",
             _st(c["status"]), "; ".join(c.get("flags", []))) for c in sorted(own, key=lambda c: (c.get("priority") or 9))]
    L.append(_t(rows, ["Subject (CN)", "Schluessel", "Signatur", "gueltig bis", "selbstsigniert", "Pfad", "genutzt von",
                       "Status", "Hinweise"]))
    if store:
        agg = {}
        for c in store:
            agg[(c.get("key_algorithm"), c.get("signature_algorithm"))] = agg.get((c.get("key_algorithm"), c.get("signature_algorithm")), 0) + 1
        L.append("\n**CA-Stores** (`%s`): Verteilung nach Schluessel/Signatur\n" % ", ".join(sorted({os.path.dirname(c["path"]) for c in store})[:6]))
        L.append(_t([(k[0], k[1], v) for k, v in sorted(agg.items(), key=lambda kv: -kv[1])], ["Schluessel", "Signatur", "Anzahl"]))

    # 8 Schluessel
    L.append("\n## 8. Schluessel\n")
    keys = A("private-key") + A("public-key") + A("dh-parameters") + A("csr")
    rows = [(a["kind"], a.get("key_algorithm"), a.get("key_bits") or "", a.get("format"),
             "`%s`" % a["path"], (a.get("file") or {}).get("owner", "") + " " + (a.get("file") or {}).get("mode", ""),
             a.get("package") or "-", ", ".join(a.get("used_by", []))[:80] or a.get("role", "-") or "-",
             (a.get("spki") or "")[:30], _st(a["status"]), "; ".join(a.get("flags", [])))
            for a in sorted(keys, key=lambda a: (a.get("priority") or 9, a["kind"], a["path"]))]
    L.append(_t(rows[:500], ["Art", "Algorithmus", "Bit", "Format", "Pfad", "Eigentuemer/Rechte", "Paket", "genutzt von",
                             "Fingerprint", "Status", "Hinweise"]))
    if len(rows) > 500:
        L.append("\n... %d weitere in der CBOM / findings.csv." % (len(rows) - 500))
    L.append("\nPrivate Schluessel werden nie ausgelesen oder ausgegeben; erfasst sind nur Metadaten und der "
             "Fingerprint des oeffentlichen Teils (SPKI-SHA256 bzw. OpenSSH-Fingerprint).")

    # 9 Secrets
    sec = A("secret")
    L.append("\n## 9. Secrets (redigiert)\n")
    if sec:
        L.append(_t([(a["rule"], "`%s`" % a["path"], a.get("line"), a.get("hint"),
                      (a.get("file") or {}).get("owner", "") + " " + (a.get("file") or {}).get("mode", ""))
                     for a in sec[:300]], ["Regel", "Datei", "Zeile", "Hinweis (gekuerzt)", "Eigentuemer/Rechte"]))
    else:
        L.append("Keine Secrets gefunden.")

    # 10 Hinweise
    L.append("\n## 10. Methodik, Werkzeuge, Einschraenkungen\n")
    L.append("- Scan ist **read-only**; einzige Netzzugriffe sind optionale Handshakes gegen lauschende Dienste auf "
             "diesem Host (`--no-probe` schaltet ab).")
    L.append("- Jeder ausgefuehrte Befehl steht in `commands.log`, Rohausgaben unter `raw/`.")
    tools = sysi.get("tools", {})
    if tools:
        L.append("- Eingesetzte Werkzeuge: " + ", ".join("%s (%s)" % kv for kv in sorted(tools.items())))
    for n in ctx.notes:
        L.append("- " + n)
    L.append("\n### Einstufung\n")
    L.append(_t([(_st("broken"), "Bereits klassisch unsicher/abgekuendigt (MD5, SHA-1-Signaturen, RC4, DES/3DES, DSA, RSA < 2048, DH < 2048)."),
                 (_st("vulnerable"), "Durch Shor-Algorithmus gebrochen: RSA, DH, ECDH/X25519, ECDSA, EdDSA."),
                 (_st("legacy"), "Veraltet, nicht akut gebrochen (HMAC-SHA1, Blowfish, CAST5, ECB-Modus)."),
                 (_st("hybrid"), "Klassisch + PQC kombiniert (z. B. X25519MLKEM768, mlkem768x25519-sha256, sntrup761x25519)."),
                 (_st("safe"), "Quantum-resistent: AES, ChaCha20, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS. Spalte CNSA 2.0 zeigt, ob zusaetzlich AES-256/SHA-384+/ML-KEM-1024/ML-DSA-87/LMS/XMSS erfuellt ist.")],
                ["Status", "Bedeutung"]))
    L.append("\n### Mathematische Basis (Spalte Basis)\n")
    L.append(_t([(_basis(b), BASIS_NOTE[b]) for b in ("lattice-module", "lattice-ntru", "lattice-unstructured", "hash", "code")],
                ["Basis", "Einordnung (Stand 2026-12)"]))
    return "\n".join(L) + "\n"


BASIS_ICON = {"lattice-module": "🔶", "lattice-ntru": "🔶", "lattice-unstructured": "🔷", "hash": "🔷", "code": "🔷"}
BASIS_NOTE = {
    "lattice-module": "ML-KEM, ML-DSA (und Hybride damit). Theoretischer quasi-polynomieller Quantenangriff "
                      "(Anthropic, 2026-11-30); fuer genormte Parameter laut CIRG derzeit weit von praktisch, kein "
                      "klassischer Fortschritt. Weiter einsetzen, aber hoechste Stufe, Hybride mit anderer Basis und "
                      "Krypto-Agilitaet.",
    "lattice-ntru": "FN-DSA (Falcon), sNTRUP761. Strukturiertes Gitter; Uebertragbarkeit der Ergebnisse ungeklaert.",
    "lattice-unstructured": "FrodoKEM. Laut CIRG/Peikert keine Fortschritte gegen unstrukturierte Gitter.",
    "hash": "SLH-DSA, LMS, XMSS. Nur von der Hashfunktion abhaengig, von den Gitter-Ergebnissen nicht betroffen; "
            "erste Wahl fuer langlebige Signaturen, Firmware und Vertrauensanker (LMS/XMSS: CNSA 2.0).",
    "code": "HQC, Classic McEliece, BIKE. Andere mathematische Basis, nicht betroffen; HQC ist NISTs zweiter KEM "
            "(Norm in Arbeit).",
}


def _basis(b):
    if not b:
        return ""
    return ("%s %s" % (BASIS_ICON[b], BASIS_DE[b])) if b in BASIS_ICON else BASIS_DE.get(b, b)


def pqc_trust_section(inv, s):
    """Report-Abschnitt 'PQC-Vertrauenslage': wie viel haengt an gitterbasierter PQC, was ist hashbasiert?"""
    L = ["\n**PQC-Vertrauenslage (Stand 2026-12)**\n"]
    pq = {n: a for n, a in inv.algorithms.items() if a.get("basis") in PQ_BASES}
    if not pq:
        L.append("Keine PQC-Verfahren gefunden. Die Gitter-Ergebnisse vom 2026-11 aendern daran nichts: RSA/ECC "
                 "bleiben durch Shor gebrochen, die Migration hat Vorrang.")
        return L
    L.append(_t([(_basis(b), ", ".join(sorted(n for n, a in pq.items() if a["basis"] == b)),
                  s.get("by_pq_basis", {}).get(b, 0)) for b in PQ_BASES if any(a["basis"] == b for a in pq.values())],
                ["Basis", "Verfahren", "Fundstellen"]))
    lat = [n for n, a in pq.items() if a["basis"] in LATTICE_STRUCTURED]
    if lat:
        L.append("\n🔶 Strukturierte Gitterverfahren (%s) bleiben empfohlen und quantum-resistent eingestuft. Seit "
                 "2026-11-30 gibt es aber einen theoretischen Quantenangriff mit quasi-polynomieller Laufzeit auf "
                 "Modul-Gitter; fuer die genormten Parameter ist er laut CIRG weit von praktisch. Empfehlung: hoechste "
                 "Stufe (ML-KEM-1024/ML-DSA-87), Hybride mit anderer mathematischer Basis, Krypto-Agilitaet; fuer "
                 "langlebige Signaturen hashbasierte Verfahren (SLH-DSA, LMS/XMSS). Details: "
                 "`docs/pqc-vertrauenslage.md`." % ", ".join(sorted(lat)))
    return L


def write_csv(ctx, path):
    cols = ["priority", "status", "kind", "name", "path", "algorithms", "key_algorithm", "key_bits", "signature_algorithm",
            "not_after", "package", "used_by", "flags", "priority_reason", "pq_basis"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(cols)
        for a in sorted(ctx.inv.assets, key=lambda a: (a.get("priority") or 9, a["kind"])):
            w.writerow([PRIO_DE.get(a.get("priority", 0)), STATUS_DE.get(a.get("status"), a.get("status")), a["kind"],
                        a["name"], a.get("path") or "", ", ".join(a.get("algorithms", [])), a.get("key_algorithm", ""),
                        a.get("key_bits", ""), a.get("signature_algorithm", ""), a.get("not_after", ""),
                        a.get("package", ""), ", ".join(a.get("used_by", []) or []), "; ".join(a.get("flags", [])),
                        a.get("priority_reason", ""), ", ".join(a.get("pq_basis") or [])])
