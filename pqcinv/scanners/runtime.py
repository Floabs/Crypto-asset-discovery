"""Laufzeit: lauschende Dienste (lokal per TLS-/SSH-Handshake gegen 127.0.0.1 pruefen) und
laufende Prozesse, die Krypto-Bibliotheken geladen haben (/proc/<pid>/maps).
Es werden nur Verbindungen zum eigenen Host aufgebaut; mit --no-probe abschaltbar.
"""
import os
import re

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
    return uniq


def probe_tls(ctx, svc, host):
    port = svc["port"]
    base = ["openssl", "s_client", "-connect", "%s:%d" % (host, port), "-servername", "localhost"]
    o = ctx.run(base + ["-brief"], inp="", timeout=8, raw="runtime/tls_%d.txt" % port)
    if not re.search(r"Protocol version|CONNECTION ESTABLISHED", o):
        return None
    g = lambda rx: (re.search(rx, o, re.M).group(1).strip() if re.search(rx, o, re.M) else "")
    info = {"version": g(r"Protocol version:\s*(.+)"), "suite": g(r"Ciphersuite:\s*(.+)"),
            "group": g(r"(?:Negotiated TLS1.3 group|Server Temp Key|Peer Temp Key):\s*([^,\s]+)"),
            "peer_sig": g(r"(?:Peer signature type|Signature type):\s*(.+)"),
            "peer_digest": g(r"Peer signing digest:\s*(.+)")}
    # Zertifikat des Dienstes holen und als Zertifikat inventarisieren
    pem = ctx.run(base + ["-showcerts"], inp="", timeout=8, record=False)
    from .keys import KeyScanner, PEM_RE
    ks = KeyScanner(ctx)
    for m in PEM_RE.finditer(pem.encode()):
        ks.cert(m.group(0), "tls://%s:%d" % (host, port), source="TLS-Handshake")
        break
    # PQ-Hybrid-Unterstuetzung pruefen, sofern das lokale OpenSSL ML-KEM kann
    pq = None
    if ctx.inv.system.get("openssl_pqc"):
        o2 = ctx.run(base + ["-brief", "-groups", "X25519MLKEM768"], inp="", timeout=8,
                     raw="runtime/tls_%d_mlkem.txt" % port)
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
    for svc in svcs[:80]:
        host = "127.0.0.1" if svc["addr"] in ("0.0.0.0", "*", "127.0.0.1") or ":" not in svc["addr"] else "::1"
        if svc["addr"] not in ("0.0.0.0", "*", "::", "127.0.0.1", "::1"):
            host = svc["addr"]
        if ":" in host:
            host = "[%s]" % host if not host.startswith("[") else host
        label = "%s:%d (%s)" % (svc["addr"], svc["port"], svc["process"] or "?")
        s = probe_ssh(ctx, svc, host.strip("[]")) if ctx.have("ssh") else None
        if s:
            a = _proto(ctx, "SSH-Dienst " + label, protocol="ssh", service=svc["process"] or "ssh", path=None,
                       kex=s["offered_kex"], auth=s["offered_hostkey"], ciphers=s["offered_ciphers"],
                       macs=s["offered_macs"], exposed=svc["public"],
                       extra={"negotiated_kex": s["negotiated_kex"], "negotiated_hostkey": s["negotiated_hostkey"],
                              "server": s["server"], "port": svc["port"], "source": "Live-Handshake"})
            continue
        t = probe_tls(ctx, svc, host)
        if t:
            info, pq = t
            kex = [info["group"]] if info["group"] else []
            a = _proto(ctx, "TLS-Dienst " + label, protocol="tls", service=svc["process"] or "?", path=None,
                       kex=kex, auth=[x for x in (info["peer_sig"],) if x], suites=[info["suite"]] if info["suite"] else [],
                       exposed=svc["public"], extra=dict(info, port=svc["port"], pq_hybrid_accepted=pq,
                                                         source="Live-Handshake"))
            if a and pq:
                a["flags"].append("akzeptiert X25519MLKEM768 (PQ-Hybrid), wenn vom Client angeboten")
                a["kex_status"] = "hybrid"
            elif a and pq is None:
                a["flags"].append("PQ-Hybrid-Unterstuetzung nicht pruefbar (lokales OpenSSL < 3.5)")
