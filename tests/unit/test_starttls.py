"""Change 0012-starttls-probing: plaintext negotiation per protocol, TLS after STARTTLS, priorities, --no-probe.

All servers are in-process fakes on a socketpair or on 127.0.0.1 (ephemeral port); nothing leaves the host.
"""
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import threading

import pytest

from conftest import need
from pqcinv import sarif
from pqcinv.output import WHY_PLAINTEXT_EXPOSED, WHY_PLAINTEXT_LOCAL, build_cbom, prioritize
from pqcinv.scanners import runtime
from pqcinv.scanners import starttls as st


# ----------------------------------------------------------------------------------------------- fake servers
def _lines(sock):
    f = sock.makefile("rb")
    return lambda: f.readline().decode().rstrip("\r\n")


def run_pair(server, proto, upgrade=False):
    """Run ``server(sock)`` against negotiate() over a socketpair; returns (result, transcript, server_seen)."""
    a, b = socket.socketpair()
    a.settimeout(3)
    b.settimeout(3)
    seen = []

    def srv():
        try:
            server(b, seen)
        except OSError:
            pass
        finally:
            b.close()

    t = threading.Thread(target=srv, daemon=True)
    t.start()
    try:
        r, log = st.negotiate(a, proto, upgrade=upgrade)
    finally:
        a.close()
        t.join(5)
    return r, log, seen


def smtp_server(ext, banner="220 mail.example ESMTP Fake\r\n"):
    def srv(s, seen):
        rl = _lines(s)
        s.sendall(banner.encode())
        if not banner.startswith("220"):
            return
        seen.append(rl())
        s.sendall(("250-mail.example\r\n" + "".join("250-%s\r\n" % e for e in ext[:-1]) +
                   "250 %s\r\n" % ext[-1]).encode())
        seen.append(rl())
    return srv


# ------------------------------------------------------------------------------------------------- candidates
def test_candidates_port_then_process_and_no_implicit_tls():
    assert st.candidates(25, "master") == ["smtp"]
    assert st.candidates(143, "dovecot") == ["imap", "pop3"]
    assert st.candidates(10143, "dovecot") == ["imap", "pop3"]
    assert st.candidates(5433, "postgres") == ["postgres"]
    assert st.candidates(3306, "") == ["mysql"]
    assert st.candidates(993, "dovecot") == [] and st.candidates(636, "slapd") == []
    assert st.candidates(8080, "nginx") == [] and st.candidates(22, "sshd") == []


# ------------------------------------------------------------------------------------------------------ SMTP
def test_smtp_starttls_and_plain_auth_before_tls():
    r, log, seen = run_pair(smtp_server(["PIPELINING", "STARTTLS", "AUTH PLAIN LOGIN", "8BITMIME"]), "smtp")
    assert r["recognized"] and r["starttls"] and r["plain_auth"] is True
    assert r["server"] == "mail.example ESMTP Fake"
    assert seen == ["EHLO pqc-inventory.localhost", "QUIT"]          # no STARTTLS command without upgrade
    assert "S: 250-STARTTLS" in log


def test_smtp_without_starttls_and_cram_only_auth():
    r, _, _ = run_pair(smtp_server(["PIPELINING", "AUTH CRAM-MD5"]), "smtp")
    assert r["recognized"] and not r["starttls"] and r["plain_auth"] is False


def test_smtp_rejects_non_smtp_banner():
    r, _, seen = run_pair(smtp_server([], banner="SSH-2.0-OpenSSH_9.6\r\n"), "smtp")
    assert not r["recognized"] and seen == []


# ------------------------------------------------------------------------------------------------------ IMAP
def imap_server(caps, greet="* OK ready"):
    def srv(s, seen):
        rl = _lines(s)
        s.sendall((greet + "\r\n").encode())
        if not greet.startswith("* OK"):
            return
        seen.append(rl())
        s.sendall(("* CAPABILITY IMAP4rev1 %s\r\na1 OK done\r\n" % caps).encode())
        seen.append(rl())
    return srv


def test_imap_starttls_with_logindisabled():
    r, _, seen = run_pair(imap_server("STARTTLS LOGINDISABLED AUTH=GSSAPI"), "imap")
    assert r["recognized"] and r["starttls"] and r["plain_auth"] is False
    assert seen == ["a1 CAPABILITY", "a2 LOGOUT"]


def test_imap_plain_login_allowed_and_preauth():
    r, _, _ = run_pair(imap_server("STARTTLS AUTH=PLAIN"), "imap")
    assert r["starttls"] and r["plain_auth"] is True

@pytest.mark.parametrize("greet", ["* PREAUTH logged in", "* BYE Too many connections"])
def test_imap_bye_and_preauth_are_not_guessed_as_plaintext(greet):
    r, _, _ = run_pair(imap_server("", greet=greet), "imap")
    assert not r["recognized"]


def test_smtp_busy_421_is_not_guessed_as_plaintext():
    def srv(s, seen):
        rl = _lines(s)
        s.sendall(b"220 mail ESMTP\r\n")
        seen.append(rl())
        s.sendall(b"421 4.7.0 too busy\r\n")
        seen.append(rl())
    r, _, seen = run_pair(srv, "smtp")
    assert not r["recognized"] and seen[-1] == "QUIT"


# ------------------------------------------------------------------------------------------------------ POP3
def test_pop3_stls_user():
    def srv(s, seen):
        rl = _lines(s)
        s.sendall(b"+OK Fake POP3\r\n")
        seen.append(rl())
        s.sendall(b"+OK\r\nTOP\r\nUIDL\r\nSTLS\r\nUSER\r\n.\r\n")
        seen.append(rl())
    r, _, seen = run_pair(srv, "pop3")
    assert r["recognized"] and r["starttls"] and r["plain_auth"] is True and seen == ["CAPA", "QUIT"]


def test_pop3_without_stls_and_sasl_only():
    def srv(s, seen):
        rl = _lines(s)
        s.sendall(b"+OK Fake POP3\r\n")
        rl()
        s.sendall(b"+OK\r\nSASL GSSAPI\r\n.\r\n")
    r, _, _ = run_pair(srv, "pop3")
    assert r["recognized"] and not r["starttls"] and r["plain_auth"] is False


# ------------------------------------------------------------------------------------------------------ LDAP
def test_ldap_request_is_exact_ber():
    req = st.ldap_starttls_request()
    assert req == bytes.fromhex("301d02010177188016") + b"1.3.6.1.4.1.1466.20037"


def ldap_response(rc, msgid=1):
    op = b"\x0a\x01" + bytes([rc]) + b"\x04\x00\x04\x00"
    body = b"\x02\x01" + bytes([msgid]) + b"\x78" + bytes([len(op)]) + op
    return b"\x30" + bytes([len(body)]) + body


@pytest.mark.parametrize("rc,offered", [(0, True), (2, False), (52, False), (53, False)])
def test_ldap_result_codes(rc, offered):
    def srv(s, seen):
        seen.append(s.recv(64))
        s.sendall(ldap_response(rc))
    r, log, seen = run_pair(srv, "ldap")
    assert r["recognized"] and r["starttls"] is offered and r["plain_auth"] is None
    assert seen == [st.ldap_starttls_request()]
    assert "S: ExtendedResponse resultCode=%d" % rc in log


def test_ldap_long_form_length_and_wrong_op():
    op = b"\x0a\x01\x00" + b"\x04\x00\x04\x81\x80" + b"x" * 128          # long-form inner length
    body = b"\x02\x01\x01\x78\x81" + bytes([len(op)]) + op
    assert st.ldap_result_code(body) == 0
    assert st.ldap_result_code(b"\x02\x01\x01\x61\x03\x0a\x01\x00") is None    # BindResponse, not Extended


def test_ldap_server_that_talks_first_is_not_ldap():
    def srv(s, seen):
        s.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        s.settimeout(1)
        try:
            seen.append(s.recv(64))
        except OSError:                 # reset: the client closed with the banner unread
            seen.append(b"")
    r, _, seen = run_pair(srv, "ldap")
    assert not r["recognized"] and seen == [b""]                     # nothing was sent to it


# -------------------------------------------------------------------------------------------------- PostgreSQL
@pytest.mark.parametrize("answer,offered", [(b"S", True), (b"N", False)])
def test_postgres_sslrequest(answer, offered):
    def srv(s, seen):
        seen.append(s.recv(8))
        s.sendall(answer)
    r, _, seen = run_pair(srv, "postgres")
    assert r["recognized"] and r["starttls"] is offered and seen == [st.PG_SSLREQUEST]


def test_postgres_rejects_ssh_banner_starting_with_s():
    # "SSH-2.0-..." starts with "S": a server that talks before the SSLRequest is not PostgreSQL
    def srv(s, seen):
        s.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        s.settimeout(1)
        try:
            seen.append(s.recv(64))
        except OSError:                 # reset: the client closed with the banner unread
            seen.append(b"")
    r, _, seen = run_pair(srv, "postgres")
    assert not r["recognized"] and seen == [b""]


def test_postgres_extra_bytes_after_answer_are_not_postgres():
    def srv(s, seen):
        s.recv(8)
        s.sendall(b"SSH-2.0-x\r\n")
    r, _, _ = run_pair(srv, "postgres")
    assert not r["recognized"]


# ------------------------------------------------------------------------------------------------------ MySQL
def mysql_greeting(caps, version=b"10.11.14-MariaDB"):
    payload = b"\x0a" + version + b"\x00" + struct.pack("<I", 7) + b"12345678" + b"\x00" + struct.pack("<H", caps) + \
        b"\x21\x02\x00" + b"\x00" * 13
    return struct.pack("<I", len(payload))[:3] + b"\x00" + payload


@pytest.mark.parametrize("caps,offered", [(0xfffe, True), (0xf7fe, False)])  # 0xf7fe: real MariaDB 10.11 without TLS
def test_mysql_client_ssl_flag(caps, offered):
    def srv(s, seen):
        s.sendall(mysql_greeting(caps))
        s.settimeout(1)
        seen.append(s.recv(64))
    r, _, seen = run_pair(srv, "mysql")
    assert r["recognized"] and r["starttls"] is offered and r["server"] == "10.11.14-MariaDB"
    assert seen == [b""]                                              # without upgrade nothing is sent


def test_mysql_upgrade_sends_sslrequest_with_next_sequence():
    def srv(s, seen):
        s.sendall(mysql_greeting(0xfffe))
        seen.append(s.recv(64))
    r, _, seen = run_pair(srv, "mysql", upgrade=True)
    assert r["upgraded"]
    pkt = seen[0]
    assert len(pkt) == 4 + 32 and pkt[3] == 1 and struct.unpack("<I", pkt[4:8])[0] & 0x0800


@pytest.mark.parametrize("data", [b"\xff\x00\x00\x00", b"\x05\x00\x00\x00\xff\x15\x04Host", b"HTTP/1.1 400\r\n"])
def test_mysql_garbage_is_not_recognized(data):
    def srv(s, seen):
        s.sendall(data)
    r, _, _ = run_pair(srv, "mysql")
    assert not r["recognized"]


def test_endless_reply_is_bounded():
    def srv(s, seen):
        s.sendall(b"220-" + b"x" * 70000)
    r, log, _ = run_pair(srv, "smtp")
    assert not r["recognized"] and log[-1].startswith("!:")


# ------------------------------------------------------------------------------------------------ handshake
def test_temp_key_group():
    assert runtime.temp_key_group("ECDH, prime256v1, 256 bits") == "prime256v1"
    assert runtime.temp_key_group("X25519, 253 bits") == "X25519"
    assert runtime.temp_key_group("DH, 2048 bits") == "DH-2048"
    assert runtime.temp_key_group("X25519MLKEM768") == "X25519MLKEM768"
    assert runtime.temp_key_group("") == ""


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("missing tools: openssl (fixture certificate)")
    d = tmp_path_factory.mktemp("cert")
    key, crt = str(d / "k.pem"), str(d / "c.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                    "-days", "2", "-subj", "/CN=starttls-fixture"], check=True, capture_output=True)
    return crt, key


class FakeSmtp:
    """SMTP server on 127.0.0.1 that offers STARTTLS (or not) and completes a real TLS handshake."""

    def __init__(self, cert, starttls=True, auth=False):
        self.auth = auth
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(*cert)
        self.starttls = starttls
        self.lsock = socket.socket()
        self.lsock.bind(("127.0.0.1", 0))
        self.lsock.listen(8)
        self.port = self.lsock.getsockname()[1]
        self.conns = 0
        self.t = threading.Thread(target=self.loop, daemon=True)
        self.t.start()

    def loop(self):
        while True:
            try:
                c, _ = self.lsock.accept()
            except OSError:
                return
            self.conns += 1
            threading.Thread(target=self.handle, args=(c,), daemon=True).start()

    def handle(self, c):
        c.settimeout(5)
        try:
            f = c.makefile("rb")
            c.sendall(b"220 fake ESMTP\r\n")
            while True:
                ln = f.readline().strip().upper()
                if not ln or ln == b"QUIT":
                    c.sendall(b"221 bye\r\n")
                    return
                if ln.startswith((b"EHLO", b"HELO")):
                    c.sendall(b"250-fake\r\n" + (b"250-STARTTLS\r\n" if self.starttls else b"") +
                              (b"250-AUTH PLAIN LOGIN\r\n" if self.auth else b"") + b"250 8BITMIME\r\n")
                elif ln == b"STARTTLS" and self.starttls:
                    c.sendall(b"220 go ahead\r\n")
                    with self.ctx.wrap_socket(c, server_side=True) as t:
                        t.recv(1)
                    return
                else:
                    c.sendall(b"502 no\r\n")
        except (OSError, ssl.SSLError):
            pass
        finally:
            c.close()

    def close(self):
        self.lsock.close()


def svc(port, public=False, process="fake-smtpd"):
    return {"addr": "0.0.0.0" if public else "127.0.0.1", "port": port, "process": process, "pid": "1",
            "public": public}


@pytest.fixture
def smtp(cert, monkeypatch):
    srv = FakeSmtp(cert)
    monkeypatch.setitem(st.PORT_PROTO, srv.port, "smtp")
    yield srv
    srv.close()


def one(ctx, prefix):
    hits = [a for a in ctx.inv.assets if a["name"].startswith(prefix)]
    assert len(hits) == 1, [a["name"] for a in ctx.inv.assets]
    return hits[0]


@need("openssl")
def test_starttls_smtp_via_openssl(ctx, smtp):
    s = svc(smtp.port)
    assert runtime.probe_starttls(ctx, s, "127.0.0.1", "127.0.0.1:%d (fake-smtpd)" % smtp.port)
    a = one(ctx, "SMTP-Dienst 127.0.0.1:%d" % smtp.port)
    assert a["protocol"] == "tls" and a["extra"]["starttls"] == "smtp" and a["extra"]["source"] == "Live-Handshake"
    assert a["extra"]["version"].startswith("TLSv1.") and a["kex"] and a["suites"]
    assert a["kex_status"] in ("vulnerable", "hybrid")
    cert = [x for x in ctx.inv.assets if x["kind"] == "certificate"]
    assert cert and cert[0]["path"] == "tls://127.0.0.1:%d" % smtp.port
    ctx.cmdlog.flush()
    log = open(os.path.join(ctx.out, "commands.log")).read()
    assert "STARTTLS-Vorpruefung smtp 127.0.0.1:%d" % smtp.port in log and "-starttls smtp" in log
    raw = os.path.join(ctx.out, "raw", "runtime")
    assert os.path.exists(os.path.join(raw, "starttls_smtp_%d_plain.txt" % smtp.port))
    assert os.path.exists(os.path.join(raw, "starttls_smtp_%d.txt" % smtp.port))


def test_starttls_smtp_python_fallback_without_openssl(ctx, smtp, monkeypatch):
    monkeypatch.setattr(type(ctx), "have", staticmethod(lambda tool: tool != "openssl"))
    assert runtime.probe_starttls(ctx, svc(smtp.port), "127.0.0.1", "x:%d" % smtp.port)
    a = one(ctx, "SMTP-Dienst x:%d" % smtp.port)
    assert a["extra"]["version"].startswith("TLSv1.") and a["suites"]
    assert "pem" not in a["extra"]
    assert "PQ-Hybrid-Unterstuetzung nicht pruefbar (openssl nicht installiert)" in a["flags"]
    assert [x for x in ctx.inv.assets if x["kind"] == "certificate"]


@pytest.mark.parametrize("auth", [True, False])
def test_plaintext_login_before_starttls_is_flagged_on_the_entry(ctx, cert, monkeypatch, auth):
    srv = FakeSmtp(cert, auth=auth)
    monkeypatch.setitem(st.PORT_PROTO, srv.port, "smtp")
    try:
        assert runtime.probe_starttls(ctx, svc(srv.port), "127.0.0.1", "a")
    finally:
        srv.close()
    a = one(ctx, "SMTP-Dienst a")
    assert ("Klartext-Anmeldung schon vor STARTTLS angeboten" in a["flags"]) is auth
    assert a["extra"]["plaintext_login_before_tls"] is auth


@need("openssl")
def test_python_fallback_when_s_client_fails(ctx, smtp, monkeypatch):
    monkeypatch.setattr(runtime, "probe_tls", lambda *a, **k: None)
    assert runtime.probe_starttls(ctx, svc(smtp.port), "127.0.0.1", "b")
    a = one(ctx, "SMTP-Dienst b")
    assert a["extra"]["handshake"] == "python-ssl" and a["extra"]["version"].startswith("TLSv1.")
    assert "PQ-Hybrid-Unterstuetzung nicht pruefbar (Handshake per Python-ssl)" in a["flags"]


def test_starttls_handshake_failure_is_recorded(ctx, monkeypatch, cert):
    srv = FakeSmtp(cert)
    monkeypatch.setitem(st.PORT_PROTO, srv.port, "smtp")
    monkeypatch.setattr(runtime, "probe_tls", lambda *a, **k: None)
    monkeypatch.setattr(runtime, "_python_starttls", lambda *a, **k: None)
    try:
        assert runtime.probe_starttls(ctx, svc(srv.port), "127.0.0.1", "y")
    finally:
        srv.close()
    assert one(ctx, "SMTP-Dienst y")["flags"] == ["STARTTLS angeboten, TLS-Handshake fehlgeschlagen"]


@pytest.mark.parametrize("public,prio,why", [(True, 1, WHY_PLAINTEXT_EXPOSED), (False, 4, WHY_PLAINTEXT_LOCAL)])
def test_plaintext_service_priority_and_outputs(ctx, cert, monkeypatch, public, prio, why):
    srv = FakeSmtp(cert, starttls=False)
    monkeypatch.setitem(st.PORT_PROTO, srv.port, "smtp")
    try:
        assert runtime.probe_starttls(ctx, svc(srv.port, public), "127.0.0.1", "z")
    finally:
        srv.close()
    prioritize(ctx)
    a = one(ctx, "SMTP-Dienst z")
    assert a["unencrypted"] and a["extra"]["unencrypted"] and a["priority"] == prio and a["priority_reason"] == why
    assert a["flags"] == ["bietet kein STARTTLS an: Verbindungen und Anmeldedaten unverschluesselt"]
    assert why in sarif.RULE_BY_REASON and sarif.RULE_BY_REASON[why][1] == prio
    json.dumps(build_cbom(ctx), default=sorted)


def test_unrecognized_port_falls_through(ctx, monkeypatch):
    lsock = socket.socket()
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(1)
    port = lsock.getsockname()[1]
    monkeypatch.setitem(st.PORT_PROTO, port, "smtp")

    def srv():
        c, _ = lsock.accept()
        c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        c.close()
    t = threading.Thread(target=srv, daemon=True)
    t.start()
    try:
        assert runtime.probe_starttls(ctx, svc(port), "127.0.0.1", "w") is False
    finally:
        lsock.close()
    assert not ctx.inv.assets


def test_closed_port_falls_through(ctx, monkeypatch):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    monkeypatch.setitem(st.PORT_PROTO, port, "smtp")
    assert runtime.probe_starttls(ctx, svc(port), "127.0.0.1", "v") is False


# ------------------------------------------------------------------------------------------- scan_runtime wiring
def test_scan_runtime_starttls_first_and_no_ssh(ctx, monkeypatch):
    ctx.probe_network = True
    calls = []
    monkeypatch.setattr(runtime, "scan_processes", lambda c: None)
    monkeypatch.setattr(runtime, "listening", lambda c: [svc(25, True, "master"), svc(8443, True, "nginx")])
    monkeypatch.setattr(runtime, "probe_starttls", lambda c, s, h, l: calls.append(("starttls", s["port"], h)) or
                        s["port"] == 25)
    monkeypatch.setattr(runtime, "probe_ssh", lambda c, s, h: calls.append(("ssh", s["port"])))
    monkeypatch.setattr(runtime, "probe_tls", lambda c, s, h, **k: calls.append(("tls", s["port"])))
    monkeypatch.setattr(type(ctx), "have", staticmethod(lambda tool: True))
    runtime.scan_runtime(ctx)
    assert calls == [("starttls", 25, "127.0.0.1"), ("starttls", 8443, "127.0.0.1"), ("ssh", 8443), ("tls", 8443)]


def test_no_probe_opens_no_connection(ctx, monkeypatch):
    assert ctx.probe_network is False
    monkeypatch.setattr(runtime, "scan_processes", lambda c: None)
    monkeypatch.setattr(runtime, "listening", lambda c: [svc(25, True, "master")])

    def boom(*a, **k):
        raise AssertionError("network connection with --no-probe")
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(st, "connect", boom)
    runtime.scan_runtime(ctx)
    assert "Handshake-Pruefung lauschender Dienste deaktiviert (--no-probe)" in ctx.notes


def test_trickling_server_hits_the_deadline(monkeypatch):
    import time
    monkeypatch.setattr(st, "DEADLINE", 1.0)

    def srv(s, seen):
        for _ in range(40):                       # one byte every 0.1 s, never a newline: 4 s if unbounded
            s.sendall(b"2")
            time.sleep(0.1)
    t0 = time.monotonic()
    r, log, _ = run_pair(srv, "smtp")
    assert not r["recognized"] and log[-1].startswith("!:") and time.monotonic() - t0 < 6


def test_is_local_address():
    assert st.is_local_address("127.0.0.1")
    assert not st.is_local_address("192.0.2.77")          # TEST-NET-1, never assigned here


def test_foreign_bound_address_is_never_probed(ctx, monkeypatch):
    ctx.probe_network = True
    calls = []
    monkeypatch.setattr(runtime, "scan_processes", lambda c: None)
    foreign = dict(svc(2525, True, "postgres"), addr="192.0.2.77")
    monkeypatch.setattr(runtime, "listening", lambda c: [foreign])
    for name in ("probe_starttls", "probe_ssh", "probe_tls"):
        monkeypatch.setattr(runtime, name, lambda *a, **k: calls.append(a))
    runtime.scan_runtime(ctx)
    assert calls == [] and any("192.0.2.77:2525" in n for n in ctx.notes)


def test_printable_escapes_control_characters():
    assert st.printable("220 ok\x1b[31mred\x9b") == "220 ok\\x1b[31mred\\x9b"


def test_python_handshake_deadline(monkeypatch):
    import time
    a, b = socket.socketpair()

    def srv():
        try:
            b.recv(4096)                             # ClientHello, then trickle garbage slowly
            for _ in range(30):
                b.sendall(b"\x16")
                time.sleep(0.1)
        except OSError:
            pass
    t = threading.Thread(target=srv, daemon=True)
    t.start()
    t0 = time.monotonic()
    with pytest.raises((ValueError, ssl.SSLError, OSError)):
        st.python_handshake(a, deadline=1.0)
    assert time.monotonic() - t0 < 2.5
    a.close()
    b.close()


@pytest.mark.parametrize("libver,kex_status,flag", [
    ((3, 0, 13), "vulnerable", "Gruppe nicht ermittelbar (Python-ssl): lokale TLS-Bibliothek ohne ML-KEM, "
                               "Schluesselaustausch daher klassisch"),
    ((3, 5, 0), "unknown", "Gruppe nicht ermittelbar (Python-ssl): Schluesselaustausch unbekannt")])
def test_python_fallback_never_ranks_safe_without_group(ctx, smtp, monkeypatch, libver, kex_status, flag):
    monkeypatch.setattr(type(ctx), "have", staticmethod(lambda tool: tool != "openssl"))
    monkeypatch.setattr(runtime.ssl, "OPENSSL_VERSION_INFO", libver)
    assert runtime.probe_starttls(ctx, svc(smtp.port, public=True), "127.0.0.1", "c")
    prioritize(ctx)
    a = one(ctx, "SMTP-Dienst c")
    assert flag in a["flags"] and a["kex_status"] == kex_status and a["status"] != "safe"
    if kex_status == "vulnerable":
        assert a["priority"] == 1


def test_ldap_four_byte_length_and_notice_of_disconnection():
    def srv(s, seen):
        s.recv(64)
        op = b"\x0a\x01\x00\x04\x00\x04\x00"
        body = b"\x02\x01\x01\x78" + bytes([len(op)]) + op
        s.sendall(b"\x30\x84" + len(body).to_bytes(4, "big") + body)
    r, _, _ = run_pair(srv, "ldap")
    assert r["recognized"] and r["starttls"]
    notice = b"\x02\x01\x00\x78\x07\x0a\x01\x34\x04\x00\x04\x00"     # messageID 0, unavailable
    assert st.ldap_result_code(notice) is None


def test_negotiate_restores_socket_timeout():
    def srv(s, seen):
        rl = _lines(s)
        s.sendall(b"+OK x\r\n")
        rl()
        s.sendall(b"+OK\r\nSTLS\r\n.\r\n")
        rl()
    a, b = socket.socketpair()
    a.settimeout(4.0)
    t = threading.Thread(target=lambda: srv(b, []), daemon=True)
    t.start()
    st.negotiate(a, "pop3")
    assert a.gettimeout() == 4.0
    t.join(3)
    a.close()
    b.close()


def test_listening_prefers_the_reachable_listener(ctx, monkeypatch):
    monkeypatch.setattr(type(ctx), "have", staticmethod(lambda tool: tool == "ss"))
    monkeypatch.setattr(ctx, "run", lambda *a, **k:
                        'LISTEN 0 100 127.0.0.1:25 0.0.0.0:* users:(("master",pid=1,fd=1))\n'
                        'LISTEN 0 100 192.168.1.5:25 0.0.0.0:* users:(("master",pid=1,fd=2))\n')
    res = runtime.listening(ctx)
    assert len(res) == 1 and res[0]["addr"] == "192.168.1.5" and res[0]["public"]
