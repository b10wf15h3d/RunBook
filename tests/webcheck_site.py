"""Local test sites for runbook-webcheck: a badly configured one and a well configured one, each served
over HTTPS (self-signed) with a plain HTTP twin, plus a small forward proxy that counts what goes
through it. Everything listens on 127.0.0.1 only and is started and stopped by the tests."""
from __future__ import annotations

import http.client
import select
import socket
import socketserver
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def make_cert(folder: Path) -> tuple[Path, Path]:
    cert, key = folder / "cert.pem", folder / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=127.0.0.1",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    return cert, key


class SiteHandler(BaseHTTPRequestHandler):
    """Behaviour is chosen by the server's `profile`: "bad" or "good". `tls` says which twin this is."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):   # keep test output quiet
        pass

    @property
    def bad(self) -> bool:
        return self.server.profile == "bad"

    def send(self, status: int, body: str = "", headers: list[tuple[str, str]] = ()) -> None:
        data = body.encode()
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def expected_host(self) -> bool:
        return self.headers.get("Host", "") == f"127.0.0.1:{self.server.server_address[1]}"

    def do_GET(self):
        self.server.seen.append((self.command, self.path, dict(self.headers)))
        if not self.server.tls:      # the plain http:// twin
            if self.bad:
                return self.send(200, "<h1>Customer portal over plain HTTP</h1>")
            return self.send(301, "", [("Location", f"https://127.0.0.1:{self.server.https_port}{self.path}")])
        if not self.expected_host():
            if self.bad:
                return self.send(302, "", [("Location", f"https://{self.headers['Host']}/login")])
            return self.send(421, "Misdirected request")
        if self.path in ("/.well-known/security.txt",):
            if self.bad:
                return self.send(404, "not found")
            return self.send(200, "Contact: mailto:security@example.test\nExpires: 2099-01-01T00:00:00Z\n",
                             [("Content-Type", "text/plain")])
        if self.path == "/security.txt":
            return self.send(404, "not found")
        headers: list[tuple[str, str]] = []
        origin = self.headers.get("Origin")
        if self.path.startswith("/api/") and origin:
            if self.bad and origin != "null":
                headers += [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")]
            elif not self.bad and origin == "https://app.example.test":
                headers += [("Access-Control-Allow-Origin", origin)]
        if self.path.startswith("/static/"):
            headers.append(("Access-Control-Allow-Origin", "*"))
        if self.path == "/":
            fwd = self.headers.get("X-Forwarded-Host")
            if self.bad:
                headers += [("Set-Cookie", "session=abc123; Path=/"),
                            ("Set-Cookie", "csrftoken=t0k3n; Path=/; SameSite=Lax"),
                            ("Set-Cookie", "lang=en; Path=/; Secure; HttpOnly; SameSite=Lax"),
                            ("Set-Cookie", "__Host-id=1; Path=/app; Secure"),
                            ("Set-Cookie", "old=; Path=/; Max-Age=0")]
                body = f'<a href="https://{fwd or "127.0.0.1"}/reset">reset</a>'
            else:
                headers += [("Set-Cookie", "session=abc123; Path=/; Secure; HttpOnly; SameSite=Strict"),
                            ("Set-Cookie", "__Host-id=1; Path=/; Secure; SameSite=Lax")]
                body = "<h1>Customer portal</h1>"
            return self.send(200, body, headers)
        if self.path == "/logout":
            self.server.logged_out = True
        return self.send(200, f"<p>{self.path}</p>", headers)

    def do_OPTIONS(self):
        self.server.seen.append((self.command, self.path, dict(self.headers)))
        if self.bad:
            return self.send(200, "", [("Allow", "GET, POST, OPTIONS, TRACE, PUT")])
        return self.send(405, "", [("Allow", "GET, POST")])

    def do_TRACE(self):
        self.server.seen.append((self.command, self.path, dict(self.headers)))
        if not self.bad:
            return self.send(405, "")
        echo = f"TRACE {self.path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in self.headers.items())
        return self.send(200, echo, [("Content-Type", "message/http")])


class Site:
    """An HTTPS site and its plain HTTP twin."""

    def __init__(self, profile: str, cert: tuple[Path, Path]):
        self.https = ThreadingHTTPServer(("127.0.0.1", 0), SiteHandler)
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), SiteHandler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert[0]), str(cert[1]))
        self.https.socket = context.wrap_socket(self.https.socket, server_side=True)
        for server, tls in ((self.https, True), (self.http, False)):
            server.profile, server.tls, server.seen, server.logged_out = profile, tls, [], False
            server.https_port = self.https.server_address[1]
            threading.Thread(target=server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"https://127.0.0.1:{self.https.server_address[1]}"

    @property
    def http_url(self) -> str:
        return f"http://127.0.0.1:{self.http.server_address[1]}"

    @property
    def seen(self) -> list:
        return self.https.seen + self.http.seen

    def close(self) -> None:
        for server in (self.https, self.http):
            server.shutdown()
            server.server_close()


class _ProxyHandler(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline().decode("latin-1").strip()
        if not line:
            return
        method, target, _ = line.split(" ", 2)
        headers = []
        while True:
            h = self.rfile.readline().decode("latin-1")
            if h in ("\r\n", "\n", ""):
                break
            headers.append(h.strip())
        self.server.requests.append((method, target))
        if method == "CONNECT":
            host, port = target.rsplit(":", 1)
            upstream = socket.create_connection((host, int(port)))
            self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            self.wfile.flush()
            client = self.connection
            try:
                while True:
                    ready, _, _ = select.select([client, upstream], [], [], 5)
                    if not ready:
                        break
                    for s in ready:
                        data = s.recv(65536)
                        if not data:
                            return
                        (upstream if s is client else client).sendall(data)
            finally:
                upstream.close()
            return
        # Plain http:// through the proxy: the request line holds the absolute URL.
        from urllib.parse import urlsplit
        parts = urlsplit(target)
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=10)
        hdrs = dict(h.split(": ", 1) for h in headers if ": " in h)
        hdrs.pop("Proxy-Connection", None)
        hdrs.update(self.server.inject)     # like a Burp session handling rule adding the session
        conn.request(method, parts.path or "/", headers=hdrs)
        resp = conn.getresponse()
        body = resp.read()
        self.wfile.write(f"HTTP/1.1 {resp.status} {resp.reason}\r\n".encode())
        for k, v in resp.getheaders():
            if k.lower() not in ("transfer-encoding", "connection"):
                self.wfile.write(f"{k}: {v}\r\n".encode())
        self.wfile.write(b"Connection: close\r\n\r\n" + body)


class Proxy(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), _ProxyHandler)
        self.requests: list[tuple[str, str]] = []
        self.inject: dict[str, str] = {}
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    def close(self) -> None:
        self.shutdown()
        self.server_close()


class SessionHandler(BaseHTTPRequestHandler):
    """A site with a login session: /account shows "Sign out" for a valid sid cookie (or bearer token),
    and redirects to /login otherwise. /logout ends the session. Tests revoke tokens to expire it."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def logged_in(self) -> bool:
        cookie = self.headers.get("Cookie", "")
        bearer = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        tokens = {part.split("=", 1)[1].strip() for part in cookie.split(";") if part.strip().startswith("sid=")}
        return bool((tokens | {bearer}) & self.server.valid)

    def do_GET(self):
        self.server.seen.append((self.path, dict(self.headers)))
        if self.path == "/logout":
            self.server.logged_out = True
            self.server.valid.clear()
        if self.path.startswith("/account") and not self.logged_in():
            body, status, extra = b"", 302, [("Location", "/login")]
        elif self.path.startswith("/account"):
            body, status, extra = b"<a href='/logout'>Sign out</a>", 200, []
        else:
            body, status, extra = b"<h1>Portal</h1>", 200, []
        self.send_response(status)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class SessionSite:
    """HTTPS and plain HTTP versions of the same logged-in site, sharing their valid sessions."""

    def __init__(self, cert: tuple[Path, Path], valid: set[str]):
        self.https = ThreadingHTTPServer(("127.0.0.1", 0), SessionHandler)
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), SessionHandler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert[0]), str(cert[1]))
        self.https.socket = context.wrap_socket(self.https.socket, server_side=True)
        self.valid = valid
        for server in (self.https, self.http):
            server.valid, server.seen, server.logged_out = valid, [], False
            threading.Thread(target=server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"https://127.0.0.1:{self.https.server_address[1]}"

    @property
    def http_url(self) -> str:
        return f"http://127.0.0.1:{self.http.server_address[1]}"

    @property
    def seen(self) -> list:
        return self.https.seen + self.http.seen

    def close(self) -> None:
        for server in (self.https, self.http):
            server.shutdown()
            server.server_close()
