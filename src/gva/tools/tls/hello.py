"""Find out whether a server still accepts TLS 1.0 or 1.1 by sending one ClientHello and reading its answer.

The built-in engine cannot ask the local OpenSSL for these versions: OpenSSL 3 refuses them
itself, so a failed handshake says nothing about the server. Instead GVA writes a plain
TLS 1.0 or 1.1 ClientHello on a TCP socket and reads only the server's first handshake
messages. A ServerHello at the requested version means the version is offered; a fatal alert
or a ServerHello at another version means it is not. No handshake is completed, no key is
exchanged and nothing is sent after the ClientHello, so this reveals what the server accepts
without ever using the old protocol.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

# Record and handshake values from RFC 2246 and RFC 4346.
_HANDSHAKE, _ALERT = 22, 21
_CLIENT_HELLO, _SERVER_HELLO, _CERTIFICATE, _SERVER_HELLO_DONE = 1, 2, 11, 14

WIRE_VERSIONS = {"TLSv1.0": 0x0301, "TLSv1.1": 0x0302}

# Suites a TLS 1.0/1.1 server would pick from: ECDHE, DHE and RSA key exchange with AES, 3DES
# and RC4, plus the renegotiation SCSV so a server is not put off by a missing extension.
SUITES = (
    0xC014, 0xC00A, 0xC013, 0xC009, 0xC012, 0xC008, 0xC011, 0xC007,
    0x0039, 0x0038, 0x0033, 0x0032, 0x0016, 0x0013,
    0x0035, 0x002F, 0x000A, 0x0005, 0x0004, 0x00FF,
)  # fmt: skip
# secp256r1, secp384r1, secp521r1, x25519: so ECDHE suites can be chosen.
_GROUPS = (23, 24, 25, 29)

# A ServerHello and certificate chain fit well inside this; anything larger is not worth reading.
READ_LIMIT = 65_536


class HelloError(ValueError):
    """The bytes from the server are not a TLS answer that can be read."""


@dataclass
class HelloAnswer:
    """What the server's first messages said."""

    offered: bool
    detail: str
    certificate: bytes | None = None


def _ext(kind: int, body: bytes) -> bytes:
    return struct.pack(">HH", kind, len(body)) + body


def client_hello(version: str, server_name: str | None) -> bytes:
    """One TLS record holding a ClientHello for ``version`` ("TLSv1.0" or "TLSv1.1")."""
    wire = WIRE_VERSIONS[version]
    extensions = b""
    if server_name:
        name = server_name.encode("idna")
        entry = b"\x00" + struct.pack(">H", len(name)) + name
        extensions += _ext(0, struct.pack(">H", len(entry)) + entry)
    groups = b"".join(struct.pack(">H", g) for g in _GROUPS)
    extensions += _ext(10, struct.pack(">H", len(groups)) + groups)
    extensions += _ext(11, b"\x01\x00")  # EC point formats: uncompressed
    suites = b"".join(struct.pack(">H", s) for s in SUITES)
    body = (
        struct.pack(">H", wire)
        + os.urandom(32)
        + b"\x00"  # no session id
        + struct.pack(">H", len(suites))
        + suites
        + b"\x01\x00"  # null compression only
        + struct.pack(">H", len(extensions))
        + extensions
    )
    handshake = bytes([_CLIENT_HELLO]) + len(body).to_bytes(3, "big") + body
    return struct.pack(">BHH", _HANDSHAKE, 0x0301, len(handshake)) + handshake


class AnswerReader:
    """Reads the server's records as they arrive and decides once it has seen enough.

    Feed it bytes with :meth:`feed`; it returns a :class:`HelloAnswer` once the answer is
    known, or ``None`` while it needs more. :class:`HelloError` means the bytes are not TLS.
    """

    def __init__(self, version: str) -> None:
        self.wire = WIRE_VERSIONS[version]
        self.version = version
        self._buffer = b""
        self._handshake = b""
        self._offered: bool | None = None
        self._detail = ""
        self.total = 0

    def feed(self, data: bytes) -> HelloAnswer | None:
        self.total += len(data)
        if self.total > READ_LIMIT:
            raise HelloError("the server sent more than expected before its first handshake messages ended")
        self._buffer += data
        while len(self._buffer) >= 5:
            kind, _record_version, length = struct.unpack(">BHH", self._buffer[:5])
            if kind not in (_HANDSHAKE, _ALERT) or length > 18_432:
                raise HelloError("the server did not answer with TLS records")
            if len(self._buffer) < 5 + length:
                return None
            fragment, self._buffer = self._buffer[5 : 5 + length], self._buffer[5 + length :]
            if kind == _ALERT:
                return self._alert(fragment)
            self._handshake += fragment
            answer = self._read_handshake()
            if answer is not None:
                return answer
        return None

    def finish(self) -> HelloAnswer | None:
        """The connection closed: return what is known, or ``None`` if nothing decided it."""
        if self._offered is not None:
            return HelloAnswer(self._offered, self._detail)
        return None

    def _alert(self, fragment: bytes) -> HelloAnswer:
        if self._offered:
            return HelloAnswer(True, self._detail)
        if len(fragment) < 2:
            raise HelloError("the server sent a short alert")
        return HelloAnswer(False, f"the server refused {self.version} with TLS alert {fragment[1]}")

    def _read_handshake(self) -> HelloAnswer | None:
        while len(self._handshake) >= 4:
            kind = self._handshake[0]
            length = int.from_bytes(self._handshake[1:4], "big")
            if len(self._handshake) < 4 + length:
                return None
            body, self._handshake = self._handshake[4 : 4 + length], self._handshake[4 + length :]
            if kind == _SERVER_HELLO:
                if len(body) < 2:
                    raise HelloError("the ServerHello is too short")
                chosen = int.from_bytes(body[:2], "big")
                if chosen != self.wire:
                    return HelloAnswer(False, f"the server answered {self.version} with version 0x{chosen:04x}")
                self._offered, self._detail = True, f"the server accepted a {self.version} ClientHello"
            elif self._offered is None:
                raise HelloError("the server's first handshake message is not a ServerHello")
            elif kind == _CERTIFICATE:
                return HelloAnswer(True, self._detail, self._leaf(body))
            elif kind == _SERVER_HELLO_DONE:
                return HelloAnswer(True, self._detail)
        return None

    @staticmethod
    def _leaf(body: bytes) -> bytes | None:
        """The first certificate in a Certificate message, or ``None`` if it is malformed."""
        if len(body) < 6:
            return None
        total = int.from_bytes(body[:3], "big")
        first = int.from_bytes(body[3:6], "big")
        if total + 3 != len(body) or first == 0 or 6 + first > len(body):
            return None
        return body[6 : 6 + first]
