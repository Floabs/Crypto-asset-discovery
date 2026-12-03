"""STARTTLS against services listening on this host (openspec change 0012-starttls-probing).

Mail, directory and database servers usually speak their own protocol first and switch to TLS on request
(SMTP/IMAP/POP3 STARTTLS, LDAP StartTLS extended operation, PostgreSQL SSLRequest, MySQL CLIENT_SSL). A plain TLS
handshake against them fails, so before 0012 their live key exchange was never observed.

Two steps per candidate service, both against the scanned host itself only:

1. ``negotiate``: a short plaintext exchange in Python (stdlib sockets) that proves the protocol and reads whether
   the server offers the upgrade. Nothing is sent but greetings, capability queries and the upgrade request; no
   login, no credentials. Its transcript (client commands and server lines, each cut at 200 characters) goes to
   raw/runtime/starttls_<proto>_<port>_plain.txt.
2. the TLS handshake itself: ``openssl s_client -starttls <proto>`` (same parsing, certificate and ML-KEM test as a
   direct TLS service), or, when openssl is missing or too old for the protocol, Python's ``ssl`` module after
   ``negotiate(..., upgrade=True)`` (version, suite and certificate; the group is then unknown).
"""
import re
import select
import socket
import ssl
import struct
import time

# well-known ports, then the listening process name (ss) as a hint; the plaintext exchange decides
PORT_PROTO = {25: "smtp", 587: "smtp", 2525: "smtp", 143: "imap", 110: "pop3", 389: "ldap", 5432: "postgres",
              3306: "mysql"}
PROC_PROTO = {"master": ("smtp",), "smtpd": ("smtp",), "exim": ("smtp",), "exim4": ("smtp",),
              "sendmail": ("smtp",), "opensmtpd": ("smtp",), "dovecot": ("imap", "pop3"), "imap-login": ("imap",),
              "pop3-login": ("pop3",), "cyrus-master": ("imap", "pop3"), "slapd": ("ldap",),
              "postgres": ("postgres",), "postmaster": ("postgres",), "mysqld": ("mysql",), "mariadbd": ("mysql",)}
# implicit TLS (SMTPS, IMAPS, POP3S, LDAPS): never STARTTLS, the direct TLS probe handles them
IMPLICIT_TLS = frozenset([465, 636, 993, 995])
LABEL = {"smtp": "SMTP", "imap": "IMAP", "pop3": "POP3", "ldap": "LDAP", "postgres": "PostgreSQL",
         "mysql": "MySQL/MariaDB"}
TIMEOUT = 5.0          # per socket operation on a well-known port
HINT_TIMEOUT = 2.0     # port chosen only from the process name: a silent server is probably another protocol
QUIET = 0.3            # client-first protocols: a server that talks first is something else (e.g. SSH)
MAX_LINES = 64         # bound every multi-line reply
DEADLINE = 15.0        # whole plaintext exchange: a server trickling bytes cannot stall the scan
LDAP_STARTTLS_OID = b"1.3.6.1.4.1.1466.20037"
PG_SSLREQUEST = struct.pack("!ii", 8, 80877103)
MYSQL_CLIENT_SSL = 0x0800


def candidates(port, process):
    """Protocols worth trying for a listening port, most likely first."""
    res = []
    if port in IMPLICIT_TLS:
        return res
    if port in PORT_PROTO:
        res.append(PORT_PROTO[port])
    for p in PROC_PROTO.get((process or "").strip(), ()):
        if p not in res:
            res.append(p)
    return res


class _Conn:
    """Line/byte reader over a socket with a hard bound on what is read."""

    def __init__(self, sock, deadline=None):
        self.sock, self.buf, self.log = sock, b"", []
        self.deadline = time.monotonic() + (DEADLINE if deadline is None else deadline)
        self.timeout = sock.gettimeout()

    def _fill(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise ValueError("deadline exceeded")
        self.sock.settimeout(min(left, self.timeout) if self.timeout else left)
        d = self.sock.recv(4096)
        if not d:
            raise EOFError("connection closed")
        self.buf += d
        if len(self.buf) > 65536:
            raise ValueError("reply too long")

    def line(self):
        while b"\n" not in self.buf:
            self._fill()
        ln, self.buf = self.buf.split(b"\n", 1)
        s = ln.rstrip(b"\r").decode("latin-1")
        self.log.append("S: " + printable(s[:200]))
        return s

    def exact(self, n):
        while len(self.buf) < n:
            self._fill()
        d, self.buf = self.buf[:n], self.buf[n:]
        return d

    def send(self, data, show=None):
        self.log.append("C: " + (show or data.decode("latin-1").rstrip("\r\n")))
        self.sock.sendall(data)

    def bye(self, data):
        """Polite goodbye (QUIT/LOGOUT); a server that already closed the connection is fine."""
        try:
            self.send(data)
        except OSError:
            pass

    def silent(self):
        """True when the server sends nothing within QUIET seconds (it waits for the client to speak first)."""
        if self.buf:
            return False
        old = self.sock.gettimeout()
        self.sock.settimeout(QUIET)
        try:
            d = self.sock.recv(1)
        except socket.timeout:
            return True
        finally:
            self.sock.settimeout(old)
        if not d:
            return True                         # closed without another byte
        self.buf += d
        return False


def _result(proto, recognized=False, starttls=False, server="", plain_auth=None):
    return {"protocol": proto, "recognized": recognized, "starttls": starttls, "server": server,
            "plain_auth": plain_auth}


def _smtp_reply(c):
    lines = []
    for _ in range(MAX_LINES):
        ln = c.line()
        lines.append(ln)
        if len(ln) < 4 or ln[3] != "-":
            break
    return lines


def _smtp(c, upgrade):
    greet = _smtp_reply(c)
    if not greet[0].startswith("220"):
        return _result("smtp")
    c.send(b"EHLO pqc-inventory.localhost\r\n")
    ehlo = _smtp_reply(c)
    if not ehlo[0].startswith("250"):
        # 421 (busy) or a server without ESMTP: whether STARTTLS exists is unknown, so do not report "no TLS"
        c.bye(b"QUIT\r\n")
        return _result("smtp")
    ext = [x[4:].strip().upper() for x in ehlo[1:]]
    auth = [x for x in ext if x.startswith("AUTH ") or x.startswith("AUTH=")]
    r = _result("smtp", True, "STARTTLS" in ext, greet[0][4:].strip(),
                any(m in a.replace("=", " ").split() for a in auth for m in ("PLAIN", "LOGIN")))
    if r["starttls"] and upgrade:
        c.send(b"STARTTLS\r\n")
        r["upgraded"] = _smtp_reply(c)[0].startswith("220")
    else:
        c.bye(b"QUIT\r\n")
    return r


def _imap_tagged(c, tag):
    lines = []
    for _ in range(MAX_LINES):
        ln = c.line()
        lines.append(ln)
        if ln.startswith(tag + " "):
            break
    return lines


def _imap(c, upgrade):
    greet = c.line()
    if not greet.startswith("* OK"):
        # "* BYE" (overloaded, shutting down) and "* PREAUTH" (pre-authenticated tunnel) say nothing about what a
        # normal client gets: not recognised, so no "unencrypted service" finding is guessed from them
        return _result("imap")
    c.send(b"a1 CAPABILITY\r\n")
    caps = set()
    for ln in _imap_tagged(c, "a1"):
        if ln.upper().startswith("* CAPABILITY"):
            caps.update(ln.upper().split()[2:])
    r = _result("imap", True, "STARTTLS" in caps, greet[2:].strip(), "LOGINDISABLED" not in caps)
    if r["starttls"] and upgrade:
        c.send(b"a2 STARTTLS\r\n")
        r["upgraded"] = _imap_tagged(c, "a2")[-1].upper().startswith("A2 OK")
    else:
        c.bye(b"a2 LOGOUT\r\n")
    return r


def _pop3(c, upgrade):
    greet = c.line()
    if not greet.startswith("+OK"):
        return _result("pop3")
    c.send(b"CAPA\r\n")
    caps = []
    if c.line().startswith("+OK"):
        for _ in range(MAX_LINES):
            ln = c.line()
            if ln == ".":
                break
            caps.append(ln.upper())
    words = {w for x in caps for w in x.split()}
    r = _result("pop3", True, "STLS" in words, greet[3:].strip(),
                "USER" in words or any(x.startswith("SASL") and ("PLAIN" in x or "LOGIN" in x) for x in caps))
    if r["starttls"] and upgrade:
        c.send(b"STLS\r\n")
        r["upgraded"] = c.line().startswith("+OK")
    else:
        c.bye(b"QUIT\r\n")
    return r


def _ber_len(c):
    n = c.exact(1)[0]
    if n < 0x80:
        return n
    k = n & 0x7F
    if not 1 <= k <= 4:                                # 4-byte long form: Active Directory/Samba encoders
        raise ValueError("BER length")
    return int.from_bytes(c.exact(k), "big")


def _ber_tlv(data, i):
    tag, n = data[i], data[i + 1]
    i += 2
    if n >= 0x80:
        k = n & 0x7F
        n, i = int.from_bytes(data[i:i + k], "big"), i + k
    return tag, data[i:i + n], i + n


def ldap_starttls_request(msgid=1):
    oid = b"\x80" + bytes([len(LDAP_STARTTLS_OID)]) + LDAP_STARTTLS_OID
    op = b"\x77" + bytes([len(oid)]) + oid
    body = b"\x02\x01" + bytes([msgid]) + op
    return b"\x30" + bytes([len(body)]) + body


def ldap_result_code(msg):
    """resultCode of an LDAP ExtendedResponse (BER body of the LDAPMessage SEQUENCE), None if it is not one."""
    tag, mid, i = _ber_tlv(msg, 0)                     # messageID
    if tag != 0x02 or mid != b"\x01":                 # 0 = Notice of Disconnection, not our answer
        return None
    tag, op, _ = _ber_tlv(msg, i)
    if tag != 0x78:                                    # [APPLICATION 24] ExtendedResponse
        return None
    tag, rc, _ = _ber_tlv(op, 0)
    return rc[0] if tag == 0x0A and len(rc) == 1 else None


def _ldap(c, upgrade):
    if not c.silent():
        return _result("ldap")
    c.send(ldap_starttls_request(), show="ExtendedRequest StartTLS (1.3.6.1.4.1.1466.20037)")
    if c.exact(1) != b"\x30":
        return _result("ldap")
    rc = ldap_result_code(c.exact(_ber_len(c)))
    if rc is None:
        return _result("ldap")
    c.log.append("S: ExtendedResponse resultCode=%d" % rc)
    r = _result("ldap", True, rc == 0)
    if r["starttls"]:
        r["upgraded"] = True
    return r


def _postgres(c, upgrade):
    if not c.silent():
        return _result("postgres")
    c.send(PG_SSLREQUEST, show="SSLRequest")
    b = c.exact(1)
    c.log.append("S: %r" % b)
    if b not in (b"S", b"N") or not c.silent():
        return _result("postgres")
    r = _result("postgres", True, b == b"S")
    if r["starttls"]:
        r["upgraded"] = True
    return r


def mysql_greeting(payload):
    """(server version, capability flags) of a protocol-10 handshake packet, None if it is not one."""
    if not payload or payload[0] != 10:
        return None
    end = payload.find(b"\x00", 1)
    if end < 0 or len(payload) < end + 1 + 4 + 8 + 1 + 2:
        return None
    caps = struct.unpack("<H", payload[end + 14:end + 16])[0]
    return payload[1:end].decode("latin-1"), caps


def _mysql(c, upgrade):
    hdr = c.exact(4)
    n = int.from_bytes(hdr[:3], "little")
    if not 0 < n <= 4096:
        return _result("mysql")
    g = mysql_greeting(c.exact(n))
    if g is None:
        return _result("mysql")
    ver, caps = g
    c.log.append("S: handshake v10 server=%s capabilities=0x%04x" % (ver[:80], caps))
    r = _result("mysql", True, bool(caps & MYSQL_CLIENT_SSL), ver)
    if r["starttls"] and upgrade:
        # SSLRequest: CLIENT_PROTOCOL_41 | CLIENT_SSL | CLIENT_SECURE_CONNECTION, max packet, utf8mb4, filler
        body = struct.pack("<IIB23x", 0x0200 | MYSQL_CLIENT_SSL | 0x8000, 1 << 24, 45)
        c.send(struct.pack("<I", len(body))[:3] + bytes([hdr[3] + 1]) + body, show="SSLRequest")
        r["upgraded"] = True
    return r


PROTOCOLS = {"smtp": _smtp, "imap": _imap, "pop3": _pop3, "ldap": _ldap, "postgres": _postgres, "mysql": _mysql}


def negotiate(sock, proto, upgrade=False):
    """Plaintext part of STARTTLS on a connected socket. Returns (result, transcript lines).

    result: protocol, recognized (the server speaks it), starttls (it offers the upgrade), server (greeting),
    plain_auth (password login offered before TLS; None when the protocol does not tell) and, with upgrade=True,
    upgraded (the socket is ready for the TLS handshake)."""
    c = _Conn(sock)
    try:
        r = PROTOCOLS[proto](c, upgrade)
    except (OSError, EOFError, ValueError, IndexError, struct.error) as ex:
        c.log.append("!: %s" % ex)
        r = _result(proto)
    finally:
        try:
            sock.settimeout(c.timeout)       # the deadline shortened it; the TLS handshake gets its own budget
        except OSError:
            pass
    return r, c.log


def connect(host, port, timeout=TIMEOUT):
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    return s


_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def printable(s):
    """Server-controlled text for raw transcripts: control characters escaped (no terminal escapes via cat)."""
    return _CTRL.sub(lambda m: "\\x%02x" % ord(m.group(0)), s)


def is_local_address(addr):
    """True when ``addr`` is assigned to this host. A listener can bind a foreign address without privilege
    (IP_FREEBIND, net.ipv4.ip_nonlocal_bind); connecting to it would leave the host (invariant 3)."""
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    try:
        with socket.socket(fam, socket.SOCK_STREAM) as s:
            s.bind((addr, 0))
        return True
    except OSError:
        return False


def _handshake(t, deadline):
    """Non-blocking TLS handshake bounded by an absolute deadline (a trickling server cannot stall it)."""
    t.setblocking(False)
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise ValueError("TLS handshake deadline exceeded")
        try:
            t.do_handshake()
            return
        except ssl.SSLWantReadError:
            select.select([t], [], [], left)
        except ssl.SSLWantWriteError:
            select.select([], [t], [], left)


def python_handshake(sock, deadline=None):
    """TLS handshake with Python's ssl module on an upgraded socket: version, suite, certificate (PEM)."""
    tctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tctx.check_hostname = False
    tctx.verify_mode = ssl.CERT_NONE          # inventory, not trust: self-signed certificates are reported too
    try:                                      # also report old/weak TLS instead of failing on it
        tctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        tctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError, AttributeError):
        pass
    with tctx.wrap_socket(sock, server_hostname="localhost", do_handshake_on_connect=False) as t:
        _handshake(t, time.monotonic() + (DEADLINE if deadline is None else deadline))
        der = t.getpeercert(binary_form=True)
        group = getattr(t, "group", None)
        return {"version": t.version() or "", "suite": (t.cipher() or ("",))[0],
                "group": (group() if callable(group) else "") or "", "peer_sig": "", "peer_digest": "",
                "pem": ssl.DER_cert_to_PEM_cert(der) if der else ""}
