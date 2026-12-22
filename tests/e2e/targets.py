"""Local targets for the end-to-end tests. Everything binds to 127.0.0.1 and lives in a thread.

``WebTarget`` is a small HTTP app with a few deliberately weak spots (reflected CORS with
credentials, missing security headers, a session cookie without flags, a version banner).
``TlsTarget`` serves the same app over TLS with a self-signed certificate made at runtime.
Nothing here ever listens on another address or reaches another host.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

LOOPBACK = "127.0.0.1"

OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "e2e users", "version": "1"},
    "paths": {
        "/api/users": {
            "get": {
                "operationId": "listUsers",
                "responses": {
                    "200": {
                        "description": "ok",
                        "content": {"application/json": {"schema": {"type": "array", "items": {"type": "object"}}}},
                    }
                },
            }
        },
        "/api/users/{id}": {
            "get": {
                "operationId": "getUser",
                "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}],
                "responses": {
                    "200": {
                        "description": "ok",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"id": {"type": "string"}, "email": {"type": "string"}},
                                }
                            }
                        },
                    }
                },
            }
        },
    },
}


class WeakHandler(BaseHTTPRequestHandler):
    """Answers GET, HEAD and OPTIONS. Every response names an old server and sets no security headers."""

    server_version = "Apache/2.4.49"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:  # quiet test output
        return

    def _send(self, code: int, body: str, ctype: str = "text/html", extra: list[tuple[str, str]] | None = None) -> None:
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Powered-By", "PHP/5.6.40")
        for name, value in extra or []:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _cors(self) -> list[tuple[str, str]]:
        # The Origin header is echoed back, so drop CR and LF to keep it from splitting the response.
        origin = (self.headers.get("Origin") or "").replace("\r", "").replace("\n", "")
        if not origin:
            return []
        return [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")]

    def do_OPTIONS(self) -> None:
        self._send(204, "", extra=[*self._cors(), ("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE")])

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/openapi.json":
            self._send(200, json.dumps(OPENAPI), "application/json")
        elif path.startswith("/api/users/"):
            body = json.dumps({"id": path.rsplit("/", 1)[1], "email": "user@example.test"})
            self._send(200, body, "application/json", self._cors())
        elif path == "/api/users":
            self._send(200, json.dumps([{"id": 1}, {"id": 2}]), "application/json", self._cors())
        elif path == "/":
            page = "<html><head><title>e2e</title></head><body><h1>local target</h1></body></html>"
            self._send(200, page, extra=[("Set-Cookie", "sessionid=e2e-not-a-secret; Path=/"), *self._cors()])
        else:
            self._send(404, "not found")


class _ServerThread:
    """A ``ThreadingHTTPServer`` on 127.0.0.1 with a free port, served from a daemon thread."""

    def __init__(self, context: ssl.SSLContext | None = None) -> None:
        self.server = ThreadingHTTPServer((LOOPBACK, 0), WeakHandler)
        self.server.daemon_threads = True
        if context is not None:
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = int(self.server.server_address[1])
        self._thread = threading.Thread(target=self.server.serve_forever, name=f"e2e-{self.port}", daemon=True)

    def __enter__(self) -> _ServerThread:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()


class WebTarget(_ServerThread):
    """Plain HTTP on 127.0.0.1."""

    @property
    def url(self) -> str:
        return f"http://{LOOPBACK}:{self.port}/"


def make_self_signed(directory: Path, common_name: str = "localhost") -> tuple[Path, Path]:
    """A throwaway EC key and a certificate for ``localhost`` and 127.0.0.1, valid for two days."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address(LOOPBACK))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = directory / "e2e-cert.pem", directory / "e2e-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return cert_path, key_path


class TlsTarget(_ServerThread):
    """The same app over TLS 1.2+ with a self-signed certificate."""

    def __init__(self, cert: Path, key: Path) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        super().__init__(context)


def free_port() -> int:
    """A port on 127.0.0.1 that was free a moment ago."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((LOOPBACK, 0))
        return int(sock.getsockname()[1])
