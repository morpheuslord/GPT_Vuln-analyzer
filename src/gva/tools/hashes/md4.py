"""MD4 (RFC 1320) for NTLM hashes, implemented here instead of taken from OpenSSL.

NTLM is MD4 over the UTF-16LE password, and the local wordlist audit needs it to check NTLM
hashes the user owns. OpenSSL 3 moved MD4 to its legacy provider, which most distributions
leave off, so ``hashlib.new("md4")`` works on some machines and not others. GVA always uses
this implementation so an audit gives the same digests, at the same speed, everywhere. MD4 is
only ever used to compare against hashes the user supplied; it never protects anything.
"""

from __future__ import annotations

import struct

_MASK = 0xFFFFFFFF


def _rotl(value: int, shift: int) -> int:
    value &= _MASK
    return ((value << shift) | (value >> (32 - shift))) & _MASK


def _compress(state: list[int], block: bytes) -> None:
    x = struct.unpack("<16I", block)
    a, b, c, d = state
    rotl = _rotl
    for i in (0, 4, 8, 12):
        a = rotl(a + ((b & c) | (~b & d)) + x[i], 3)
        d = rotl(d + ((a & b) | (~a & c)) + x[i + 1], 7)
        c = rotl(c + ((d & a) | (~d & b)) + x[i + 2], 11)
        b = rotl(b + ((c & d) | (~c & a)) + x[i + 3], 19)
    for i in (0, 1, 2, 3):
        a = rotl(a + ((b & c) | (b & d) | (c & d)) + x[i] + 0x5A827999, 3)
        d = rotl(d + ((a & b) | (a & c) | (b & c)) + x[i + 4] + 0x5A827999, 5)
        c = rotl(c + ((d & a) | (d & b) | (a & b)) + x[i + 8] + 0x5A827999, 9)
        b = rotl(b + ((c & d) | (c & a) | (d & a)) + x[i + 12] + 0x5A827999, 13)
    for i in (0, 2, 1, 3):
        a = rotl(a + (b ^ c ^ d) + x[i] + 0x6ED9EBA1, 3)
        d = rotl(d + (a ^ b ^ c) + x[i + 8] + 0x6ED9EBA1, 9)
        c = rotl(c + (d ^ a ^ b) + x[i + 4] + 0x6ED9EBA1, 11)
        b = rotl(b + (c ^ d ^ a) + x[i + 12] + 0x6ED9EBA1, 15)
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


def md4_hex(data: bytes) -> str:
    """MD4 of ``data`` as lowercase hex (the same as :func:`md4_pure`)."""
    return md4_pure(data)


def ntlm_hex(password: bytes) -> str:
    """The NTLM hash of a UTF-8 password: MD4 over its UTF-16LE form."""
    return md4_hex(password.decode("utf-8", "replace").encode("utf-16le"))
