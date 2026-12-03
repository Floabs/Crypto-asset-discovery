"""Fake mail services for the distro E2E scan (0012-starttls-probing), stdlib only, loopback only.

  127.0.0.1:2525  SMTP with STARTTLS (certificate/key from argv) and AUTH PLAIN before TLS
  127.0.0.1:110   POP3 without STLS (plaintext service, loopback only -> P4)
Usage: fake_starttls.py CERT KEY READY_FILE   (runs until killed; READY_FILE is written once both listen)
"""
import socket
import ssl
import sys
import threading

CERT, KEY, READY = sys.argv[1:4]
TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
TLS.load_cert_chain(CERT, KEY)


def smtp(c):
    f = c.makefile("rb")
    c.sendall(b"220 e2e.invalid ESMTP fake\r\n")
    while True:
        ln = f.readline().strip().upper()
        if not ln or ln == b"QUIT":
            c.sendall(b"221 bye\r\n")
            return
        if ln.startswith(b"EHLO"):
            c.sendall(b"250-e2e.invalid\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n")
        elif ln == b"STARTTLS":
            c.sendall(b"220 ready\r\n")
            with TLS.wrap_socket(c, server_side=True) as t:
                t.recv(1)
            return
        else:
            c.sendall(b"502 no\r\n")


def pop3(c):
    f = c.makefile("rb")
    c.sendall(b"+OK fake POP3\r\n")
    while True:
        ln = f.readline().strip().upper()
        if not ln or ln == b"QUIT":
            c.sendall(b"+OK bye\r\n")
            return
        if ln == b"CAPA":
            c.sendall(b"+OK\r\nUSER\r\nUIDL\r\n.\r\n")
        else:
            c.sendall(b"-ERR no\r\n")


def serve(port, handler):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(16)

    def loop():
        while True:
            c, _ = s.accept()
            c.settimeout(10)

            def run(c=c):
                try:
                    handler(c)
                except (OSError, ssl.SSLError):
                    pass
                finally:
                    c.close()
            threading.Thread(target=run, daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


serve(2525, smtp)
serve(110, pop3)
open(READY, "w").close()
threading.Event().wait()
