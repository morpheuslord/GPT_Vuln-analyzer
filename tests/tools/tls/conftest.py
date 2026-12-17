"""A loopback TLS server and a certificate factory, so the built-in prober is tested against real handshakes."""

from __future__ import annotations

import socket
import ssl
import struct
import threading
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

CertFiles = tuple[Path, Path]


def make_cert(
    directory: Path, cn: str = "localhost", sans: tuple[str, ...] = ("localhost",), key_bits: int = 2048,
    days: int = 90, start_days: int = -1, name: str = "cert",
) -> CertFiles:  # fmt: skip
    """Write a self-signed certificate and key; ``start_days`` is the offset of not_before from today."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_bits)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    start = datetime.now(UTC) + timedelta(days=start_days)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    )
    cert = builder.sign(key, hashes.SHA256())
    cert_path, key_path = directory / f"{name}.pem", directory / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    return cert_path, key_path


class TlsServer:
    """Tiny threaded server. ``mode`` picks how it misbehaves: tls, silent, garbage, close or reset."""

    def __init__(
        self, files: CertFiles | None, mode: str = "tls", minimum: ssl.TLSVersion = ssl.TLSVersion.TLSv1_2,
        maximum: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3, hsts: str | None = None, ciphers: str | None = None,
    ) -> None:  # fmt: skip
        self.mode, self.hsts = mode, hsts
        self.accepts = 0
        self._stop = threading.Event()
        self._ctx: ssl.SSLContext | None = None
        if files:
            self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self._ctx.set_ciphers(ciphers or "DEFAULT:@SECLEVEL=0")
            self._ctx.minimum_version, self._ctx.maximum_version = minimum, maximum
            self._ctx.load_cert_chain(files[0], files[1])
        self._sock = socket.socket()
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(64)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> TlsServer:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=3)
        self._sock.close()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (TimeoutError, OSError):
                continue
            self.accepts += 1
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(3)
            if self.mode == "close":
                return
            if self.mode == "reset":
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                return
            if self.mode == "garbage":
                conn.sendall(b"HTTP/1.0 400 plain text, not TLS\r\n\r\n")
                return
            if self.mode == "silent":
                self._stop.wait(5)
                return
            assert self._ctx is not None
            with self._ctx.wrap_socket(conn, server_side=True) as tls:
                data = tls.recv(4096)
                if data.startswith(b"HEAD"):
                    lines = ["HTTP/1.1 200 OK"]
                    if self.hsts is not None:
                        lines.append(f"Strict-Transport-Security: {self.hsts}")
                    lines += ["Content-Length: 0", "Connection: close", "", ""]
                    tls.sendall("\r\n".join(lines).encode())
        except (OSError, ssl.SSLError):
            pass
        finally:
            conn.close()


@pytest.fixture
def server_factory(tmp_path: Path) -> Iterator[Callable[..., TlsServer]]:
    servers: list[TlsServer] = []

    def build(mode: str = "tls", cert: CertFiles | None = None, **kwargs: object) -> TlsServer:
        files = cert or (make_cert(tmp_path) if mode == "tls" else None)
        server = TlsServer(files, mode, **kwargs).start()  # type: ignore[arg-type]
        servers.append(server)
        return server

    yield build
    for server in servers:
        server.stop()
