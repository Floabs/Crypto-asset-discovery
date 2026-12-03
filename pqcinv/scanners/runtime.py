"""Laufzeit: lauschende Dienste (lokal per TLS-/SSH-Handshake gegen 127.0.0.1 pruefen) und
laufende Prozesse, die Krypto-Bibliotheken geladen haben (/proc/<pid>/maps).
Es werden nur Verbindungen zum eigenen Host aufgebaut; mit --no-probe abschaltbar.
"""
import os
import re
import ssl

from .configs import _proto
from .software import lib_family


def scan_processes(ctx):
    ctx.cmdlog.write("$ python: /proc/<pid>/maps lesen -> welche laufenden Prozesse nutzen Krypto-Bibliotheken\n")
    procs, stale = {}, set()
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            libs = set()
            with open("/proc/%s/maps" % pid) as f:
                for l in f:
                    if ".so" not in l:
                        continue
                    deleted = l.rstrip().endswith("(deleted)")
                    path = l.split(None, 5)[-1].replace(" (deleted)", "").strip()
                    fam = lib_family(os.path.basename(path))
                    if fam:
                        libs.add(fam)
                        if deleted:
                            stale.add((fam, pid))
            comm = open("/proc/%s/comm" % pid).read().strip()
            exe = os.readlink("/proc/%s/exe" % pid)
        except OSError:
            continue
        for fam in libs:
            label = "%s (%s)" % (comm, exe.replace(" (deleted)", ""))
            procs.setdefault(fam, set()).add(label)
            if (fam, pid) in stale:
                ctx.inv.lib(fam, stale={label})
    stale_procs = sorted({p for d in ctx.inv.libraries.values() for p in d.get("stale", ())})
    if stale_procs:
        ctx.note("Prozesse nutzen eine bereits ersetzte (geloeschte) Version einer Krypto-Bibliothek - nach "
                 "Updates neu starten: " + ", ".join(stale_procs[:15]))
    for fam, users in procs.items():
        ctx.inv.lib(fam, running=users)
    ctx.save_raw("runtime/processes-crypto-libs.txt", "\n".join(
        "%s:\n  %s" % (f, "\n  ".join(sorted(u))) for f, u in sorted(procs.items())))
    if not ctx.is_root:
        ctx.note("Ohne Root sind nur eigene Prozesse in /proc sichtbar")


def proc_net_listen(root="/proc"):
    """Fallback without ss (e.g. minimal containers): LISTEN sockets from /proc/net/tcp{,6}."""
    import socket
    import struct
    res = []
    for fn, fam in (("net/tcp", socket.AF_INET), ("net/tcp6", socket.AF_INET6)):
        try:
            lines = open(os.path.join(root, fn)).read().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            p = line.split()
            if len(p) < 4 or p[3] != "0A":          # 0A = TCP_LISTEN
                continue
            hexaddr, hexport = p[1].split(":")
            raw = bytes.fromhex(hexaddr)
            if fam == socket.AF_INET:
                addr = socket.inet_ntop(fam, raw[::-1])
            else:
                addr = socket.inet_ntop(fam, b"".join(struct.pack("<I", w) for w in struct.unpack(">4I", raw)))
            res.append("LISTEN 0 0 %s:%d 0.0.0.0:*" % (addr if fam == socket.AF_INET else "[%s]" % addr,
                                                        int(hexport, 16)))
    return "\n".join(res)


def listening(ctx):
    if ctx.have("ss"):
        o = ctx.run(["ss", "-H", "-tlnp"], raw="runtime/ss-tlnp.txt")
    else:
        ctx.cmdlog.write("$ python: /proc/net/tcp{,6} lesen (ss nicht installiert)\n")
        o = proc_net_listen()
        ctx.save_raw("runtime/proc-net-listen.txt", o)
    res = []
    for line in o.splitlines():
        p = line.split()
        if len(p) < 4:
            continue
        local = p[3]
        m = re.match(r"(.*):(\d+)$", local)
        if not m:
            continue
        addr, port = m.group(1).strip("[]"), int(m.group(2))
        proc = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
        res.append({"addr": addr, "port": port, "process": proc.group(1) if proc else "",
                    "pid": proc.group(2) if proc else "", "public": addr not in ("127.0.0.1", "::1", "127.0.0.53", "127.0.0.54")})
    seen, uniq = set(), []
    for r in res:
        if r["port"] not in seen:
            seen.add(r["port"])
            uniq.append(r)
        elif r["public"]:
            # same port on loopback and on a reachable address: keep the reachable listener, its finding
            # decides the priority (0012: an unencrypted public service must not be hidden behind 127.0.0.1)
            i = next(i for i, u in enumerate(uniq) if u["port"] == r["port"])
            if not uniq[i]["public"]:
                uniq[i] = r
    return uniq


def temp_key_group(v):
    """Group name from s_client's key line: "X25519, 253 bits" -> X25519, "ECDH, prime256v1, 256 bits" ->
    prime256v1 (before 0012 only the generic "ECDH" was kept), "DH, 2048 bits" -> DH-2048."""
    parts = [x.strip() for x in v.split(",") if x.strip()]
    if not parts:
        return ""
    if parts[0] == "ECDH" and len(parts) > 1:
        return parts[1]
    if parts[0] == "DH" and len(parts) > 1 and parts[1].split()[0].isdigit():
        return "DH-" + parts[1].split()[0]
    return parts[0]


def parse_brief(o):
    """Handshake parameters from ``openssl s_client -brief``; None when no handshake completed."""
    if not re.search(r"Protocol version|CONNECTION ESTABLISHED", o):
        return None
    g = lambda rx: (re.search(rx, o, re.M).group(1).strip() if re.search(rx, o, re.M) else "")
    return {"version": g(r"Protocol version:\s*(.+)"), "suite": g(r"Ciphersuite:\s*(.+)"),
            "group": temp_key_group(g(r"(?:Negotiated TLS1.3 group|Server Temp Key|Peer Temp Key):\s*(.+)")),
            "peer_sig": g(r"(?:Peer signature type|Signature type):\s*(.+)"),
            "peer_digest": g(r"Peer signing digest:\s*(.+)")}


def _inventory_cert(ctx, pem, host, port):
    from .keys import KeyScanner, PEM_RE
    ks = KeyScanner(ctx)
    for m in PEM_RE.finditer(pem.encode() if isinstance(pem, str) else pem):
        ks.cert(m.group(0), "tls://%s:%d" % (host, port), source="TLS-Handshake")
        break


def probe_tls(ctx, svc, host, starttls=None):
    """TLS handshake with openssl s_client; ``starttls``: protocol for ``-starttls`` (0012)."""
    port = svc["port"]
    base = ["openssl", "s_client", "-connect", "%s:%d" % (host, port), "-servername", "localhost"]
    if starttls:
        base += ["-starttls", starttls]
    tag = "starttls_%s_%d" % (starttls, port) if starttls else "tls_%d" % port
    o = ctx.run(base + ["-brief"], inp="", timeout=8, raw="runtime/%s.txt" % tag)
    info = parse_brief(o)
    if info is None:
        return None
    # Zertifikat des Dienstes holen und als Zertifikat inventarisieren
    pem = ctx.run(base + ["-showcerts"], inp="", timeout=8)
    _inventory_cert(ctx, pem, host, port)
    # PQ-Hybrid-Unterstuetzung pruefen, sofern das lokale OpenSSL ML-KEM kann
    pq = None
    if ctx.inv.system.get("openssl_pqc"):
        o2 = ctx.run(base + ["-brief", "-groups", "X25519MLKEM768"], inp="", timeout=8,
                     raw="runtime/%s_mlkem.txt" % tag)
        pq = bool(re.search(r"Protocol version", o2))
    return info, pq


def probe_ssh(ctx, svc, host):
    o = ctx.run(["ssh", "-vv", "-p", str(svc["port"]), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                 "-o", "UserKnownHostsFile=/dev/null", "-o", "PreferredAuthentications=none",
                 "-o", "IdentitiesOnly=yes", "-o", "IdentityFile=/dev/null", "-o", "ConnectTimeout=5",
                 "pqc-inventory-probe@" + host, "true"], timeout=12, raw="runtime/ssh_%d.txt" % svc["port"])
    if "remote software version" not in o and "Remote protocol version" not in o:
        return None
    srv = re.search(r"peer server KEXINIT proposal\n(?:.*\n)*?.*KEX algorithms: (.*)\n(?:.*\n)*?.*host key algorithms: (.*)\n"
                    r"(?:.*\n)*?.*ciphers ctos: (.*)\n(?:.*\n)*?.*MACs ctos: (.*)\n", o)
    neg = re.search(r"kex: algorithm: (\S+)", o)
    hk = re.search(r"kex: host key algorithm: (\S+)", o)
    ver = re.search(r"remote software version (\S+)", o)
    return {"offered_kex": srv.group(1).split(",") if srv else [], "offered_hostkey": srv.group(2).split(",") if srv else [],
            "offered_ciphers": srv.group(3).split(",") if srv else [], "offered_macs": srv.group(4).split(",") if srv else [],
            "negotiated_kex": neg.group(1) if neg else "", "negotiated_hostkey": hk.group(1) if hk else "",
            "server": ver.group(1) if ver else ""}


def _tls_asset(ctx, name, svc, info, pq, **extra):
    kex = [info["group"]] if info.get("group") else []
    a = _proto(ctx, name, protocol="tls", service=svc["process"] or "?", path=None,
               kex=kex, auth=[x for x in (info.get("peer_sig"),) if x], suites=[info["suite"]] if info.get("suite") else [],
               exposed=svc["public"], extra=dict({k: v for k, v in info.items() if k != "pem"}, port=svc["port"],
                                                 pq_hybrid_accepted=pq, source="Live-Handshake", **extra))
    if a and info.get("group_unknown"):
        if info.get("group_inferred"):
            a["flags"].append("Gruppe nicht ermittelbar (Python-ssl): lokale TLS-Bibliothek ohne ML-KEM, "
                              "Schluesselaustausch daher klassisch")
        else:
            a["flags"].append("Gruppe nicht ermittelbar (Python-ssl): Schluesselaustausch unbekannt")
            a["kex_status"] = "unknown"
            if a.get("status") == "safe":
                a["status"] = "unknown"
    if a and pq:
        a["flags"].append("akzeptiert X25519MLKEM768 (PQ-Hybrid), wenn vom Client angeboten")
        a["kex_status"] = "hybrid"
    elif a and pq is None:
        if extra.get("handshake") == "python-ssl":
            a["flags"].append("PQ-Hybrid-Unterstuetzung nicht pruefbar (openssl nicht installiert)" if not ctx.have("openssl")
                              else "PQ-Hybrid-Unterstuetzung nicht pruefbar (Handshake per Python-ssl)")
        else:
            a["flags"].append("PQ-Hybrid-Unterstuetzung nicht pruefbar (lokales OpenSSL < 3.5)")
    return a


def probe_starttls(ctx, svc, host, label):
    """STARTTLS services (0012): True when the port spoke one of the protocols, so no other probe is needed."""
    from . import starttls as st
    port = svc["port"]
    for proto in st.candidates(port, svc["process"]):
        ctx.cmdlog.write("$ python: STARTTLS-Vorpruefung %s %s:%d (Begruessung, Faehigkeiten, kein Login)\n"
                         % (proto, host, port))
        ctx.cmdlog.flush()
        try:
            with st.connect(host, port, st.TIMEOUT if port in st.PORT_PROTO else st.HINT_TIMEOUT) as sock:
                r, log = st.negotiate(sock, proto)
        except OSError as ex:
            ctx.cmdlog.write("#   -> Fehler: %s\n" % ex)
            return False                       # not reachable now: leave the port to the other probes
        ctx.save_raw("runtime/starttls_%s_%d_plain.txt" % (proto, port), "\n".join(log))
        if not r["recognized"]:
            continue
        name = "%s-Dienst %s" % (st.LABEL[proto], label)
        extra = {"starttls": proto, "server": r["server"], "plaintext_login_before_tls": r["plain_auth"]}
        if not r["starttls"]:
            ctx.inv.add("protocol", name, protocol=proto, path=None, service=svc["process"] or proto, kex=[],
                            authentication=[], ciphers=[], macs=[], suites=[], kex_status="", status="unknown",
                            flags=["bietet kein STARTTLS an: Verbindungen und Anmeldedaten unverschluesselt"],
                            exposed=svc["public"], algorithms=[], unencrypted=True,
                            extra=dict(extra, port=port, source="Live-Handshake", unencrypted=True))
            return True
        t = probe_tls(ctx, svc, host if ":" not in host else "[%s]" % host, starttls=proto) \
            if ctx.have("openssl") else None
        if t is None:
            t = _python_starttls(ctx, st, host, port, proto)
            if t is not None:
                extra["handshake"] = "python-ssl"
        if t is None:
            ctx.inv.add("protocol", name, protocol="tls", path=None, service=svc["process"] or proto, kex=[],
                        authentication=[], ciphers=[], macs=[], suites=[], kex_status="", status="unknown",
                        flags=["STARTTLS angeboten, TLS-Handshake fehlgeschlagen"], exposed=svc["public"],
                        algorithms=[], extra=dict(extra, port=port, source="Live-Handshake"))
            return True
        a = _tls_asset(ctx, name, svc, *t, **extra)
        if a and r["plain_auth"]:
            a["flags"].append("Klartext-Anmeldung schon vor STARTTLS angeboten")
        return True
    return False


def _python_starttls(ctx, st, host, port, proto):
    """Handshake with Python's ssl module when openssl is missing or lacks ``-starttls`` for the protocol."""
    ctx.cmdlog.write("$ python: STARTTLS %s %s:%d + TLS-Handshake (ssl-Modul)\n" % (proto, host, port))
    ctx.cmdlog.flush()
    try:
        with st.connect(host, port) as sock:
            r, _ = st.negotiate(sock, proto, upgrade=True)
            if not r.get("upgraded"):
                return None
            info = st.python_handshake(sock)
    except (OSError, ValueError) as ex:
        ctx.cmdlog.write("#   -> Fehler: %s\n" % ex)
        return None
    if info.get("pem"):
        _inventory_cert(ctx, info["pem"], host if ":" not in host else "[%s]" % host, port)
    if not info["group"]:
        # ssl exposes no group before Python 3.15. A library without ML-KEM (OpenSSL < 3.5) can only have
        # negotiated a classical group, so the entry must not rank as "safe" from its AES/SHA suite alone.
        info["group_unknown"] = True
        if getattr(ssl, "OPENSSL_VERSION_INFO", (0,)) < (3, 5):
            info["group"] = "ECDH"
            info["group_inferred"] = "classical (local TLS library without ML-KEM)"
    return info, None



def scan_runtime(ctx):
    ctx.log("[runtime] Laufzeit: lauschende Dienste und Prozesse mit Krypto-Bibliotheken")
    if not ctx.live:
        # an image does not run: no processes, no ports; /proc and loopback belong to the scanning host (0008)
        ctx.note("Image-Scan: Laufzeitpruefung (Prozesse, lauschende Dienste, Handshakes) entfaellt - "
                 "das Image laeuft nicht")
        return
    scan_processes(ctx)
    svcs = listening(ctx)
    ctx.inv.system["listening"] = svcs
    if not ctx.probe_network:
        ctx.note("Handshake-Pruefung lauschender Dienste deaktiviert (--no-probe)")
        return
    skipped = []
    for svc in svcs[:80]:
        host = "127.0.0.1" if svc["addr"] in ("0.0.0.0", "*", "127.0.0.1") or ":" not in svc["addr"] else "::1"
        if svc["addr"] not in ("0.0.0.0", "*", "::", "127.0.0.1", "::1"):
            host = svc["addr"]
            from .starttls import is_local_address
            if not is_local_address(host.strip("[]").split("%")[0]):
                # bound with IP_FREEBIND / ip_nonlocal_bind (e.g. an HA virtual IP held by another node):
                # a connection would leave this host (invariant 3)
                skipped.append("%s:%d" % (svc["addr"], svc["port"]))
                continue
        if ":" in host:
            host = "[%s]" % host if not host.startswith("[") else host
        label = "%s:%d (%s)" % (svc["addr"], svc["port"], svc["process"] or "?")
        # mail, directory and database ports speak their own protocol first (0012); this also keeps the SSH
        # banner out of their logs
        if probe_starttls(ctx, svc, host.strip("[]"), label):
            continue
        s = probe_ssh(ctx, svc, host.strip("[]")) if ctx.have("ssh") else None
        if s:
            _proto(ctx, "SSH-Dienst " + label, protocol="ssh", service=svc["process"] or "ssh", path=None,
                       kex=s["offered_kex"], auth=s["offered_hostkey"], ciphers=s["offered_ciphers"],
                       macs=s["offered_macs"], exposed=svc["public"],
                       extra={"negotiated_kex": s["negotiated_kex"], "negotiated_hostkey": s["negotiated_hostkey"],
                              "server": s["server"], "port": svc["port"], "source": "Live-Handshake"})
            continue
        t = probe_tls(ctx, svc, host)
        if t:
            _tls_asset(ctx, "TLS-Dienst " + label, svc, *t)
    if skipped:
        ctx.note("Nicht gepruefte Dienste: Adresse gehoert nicht zu diesem Host (nicht-lokal gebunden, z. B. "
                 "virtuelle HA-IP) - kein Handshake, damit kein fremder Host kontaktiert wird: " + ", ".join(skipped))
