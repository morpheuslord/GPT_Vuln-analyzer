"""MD4 (RFC 1320) for NTLM hashes, used when this Python's OpenSSL has no MD4.

OpenSSL 3 moved MD4 to its legacy provider, which most distributions leave off, so
``hashlib.new("md4")`` fails there. NTLM is MD4 over the UTF-16LE password, and the local
wordlist audit needs it to check NTLM hashes the user owns. This pure-Python version is
slower than OpenSSL's but gives the same digests; it is only ever used on local data.
"""

from __future__ import annotations

import hashlib
import struct

_MASK = 0xFFFFFFFF


def _rotl(value: int, shift: int) -> int:
    value &= _MASK
    return ((value << shift) | (value >> (32 - shift))) & _MASK


def _compress(state: list[int], block: bytes) -> None:
    x = struct.unpack("<16I", block)
    a, b, c, d = state

    def f(x_: int, y: int, z: int) -> int:
        return (x_ & y) | (~x_ & z)

    def g(x_: int, y: int, z: int) -> int:
        return (x_ & y) | (x_ & z) | (y & z)

    def h(x_: int, y: int, z: int) -> int:
        return x_ ^ y ^ z

    for i in (0, 4, 8, 12):
        a = _rotl(a + f(b, c, d) + x[i], 3)
        d = _rotl(d + f(a, b, c) + x[i + 1], 7)
        c = _rotl(c + f(d, a, b) + x[i + 2], 11)
        b = _rotl(b + f(c, d, a) + x[i + 3], 19)
    for i in (0, 1, 2, 3):
        a = _rotl(a + g(b, c, d) + x[i] + 0x5A827999, 3)
        d = _rotl(d + g(a, b, c) + x[i + 4] + 0x5A827999, 5)
        c = _rotl(c + g(d, a, b) + x[i + 8] + 0x5A827999, 9)
        b = _rotl(b + g(c, d, a) + x[i + 12] + 0x5A827999, 13)
    for i in (0, 2, 1, 3):
        a = _rotl(a + h(b, c, d) + x[i] + 0x6ED9EBA1, 3)
        d = _rotl(d + h(a, b, c) + x[i + 8] + 0x6ED9EBA1, 9)
        c = _rotl(c + h(d, a, b) + x[i + 4] + 0x6ED9EBA1, 11)
        b = _rotl(b + h(c, d, a) + x[i + 12] + 0x6ED9EBA1, 15)
    state[0] = (state[0] + a) & _MASK
    state[1] = (state[1] + b) & _MASK
    state[2] = (state[2] + c) & _MASK
    state[3] = (state[3] + d) & _MASK


def md4_pure(data: bytes) -> str:
    """The MD4 digest of ``data`` as lowercase hex, computed without OpenSSL."""
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    padded = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + struct.pack("<Q", (len(data) * 8) & (2**64 - 1))
    for offset in range(0, len(padded), 64):
        _compress(state, padded[offset : offset + 64])
    return struct.pack("<4I", *state).hex()


def _openssl_has_md4() -> bool:
    try:
        hashlib.new("md4", b"", usedforsecurity=False)
    except ValueError:
        return False
    return True


OPENSSL_MD4 = _openssl_has_md4()


def md4_hex(data: bytes) -> str:
    """MD4 of ``data`` as lowercase hex: OpenSSL's when it has MD4, else the pure-Python one."""
    if OPENSSL_MD4:
        return hashlib.new("md4", data, usedforsecurity=False).hexdigest()
    return md4_pure(data)


def ntlm_hex(password: bytes) -> str:
    """The NTLM hash of a UTF-8 password: MD4 over its UTF-16LE form."""
    return md4_hex(password.decode("utf-8", "replace").encode("utf-16le"))
