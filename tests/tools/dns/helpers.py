"""Small builders the dns tests share."""

from __future__ import annotations

import base64

from gva.tools.dns.checks import CheckSuite
from gva.tools.dns.observation import DnsObservation


def build(domain: str = "example.com", **kw) -> DnsObservation:
    return DnsObservation(domain=domain, **kw)


def report(obs: DnsObservation):
    return CheckSuite().run(obs)


def rule_ids(obs: DnsObservation) -> list[str]:
    return [f.rule_id for f in report(obs).findings]


def _der(tag: int, body: bytes) -> bytes:
    if len(body) < 128:
        return bytes([tag, len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def rsa_spki_b64(bits: int) -> str:
    """A well-formed SubjectPublicKeyInfo whose modulus has exactly ``bits`` bits (not a real key)."""
    modulus = ((1 << (bits - 1)) | 1).to_bytes((bits + 7) // 8, "big")
    integer_n = _der(0x02, modulus if modulus[0] < 0x80 else b"\x00" + modulus)
    rsa_key = _der(0x30, integer_n + _der(0x02, b"\x01\x00\x01"))
    algorithm = _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010101")) + b"\x05\x00")
    spki = _der(0x30, algorithm + _der(0x03, b"\x00" + rsa_key))
    return base64.b64encode(spki).decode()


def rsa_pkcs1_b64(bits: int) -> str:
    modulus = ((1 << (bits - 1)) | 1).to_bytes((bits + 7) // 8, "big")
    integer_n = _der(0x02, modulus if modulus[0] < 0x80 else b"\x00" + modulus)
    return base64.b64encode(_der(0x30, integer_n + _der(0x02, b"\x01\x00\x01"))).decode()
