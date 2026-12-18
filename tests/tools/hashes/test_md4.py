"""The pure-Python MD4 matches RFC 1320 and OpenSSL, so NTLM audits work where OpenSSL lacks MD4."""

from __future__ import annotations

import hashlib

import pytest

from gva.tools.hashes import md4

RFC1320 = {
    b"": "31d6cfe0d16ae931b73c59d7e0c089c0",
    b"a": "bde52cb31de33e46245e05fbdbd6fb24",
    b"abc": "a448017aaf21d8525fc10ae87aa6729d",
    b"message digest": "d9130a8164549fe818874806e1c7014b",
    b"abcdefghijklmnopqrstuvwxyz": "d79e1c308aa5bbcdeea8ed63df412da9",
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789": "043f8582f241db351ce627e153e7f0e4",
    b"1234567890" * 8: "e33b4ddc9c38f2199c3e7b164fcc0536",
}


@pytest.mark.parametrize(("data", "digest"), RFC1320.items())
def test_rfc1320_vectors(data: bytes, digest: str) -> None:
    assert md4.md4_pure(data) == digest


def test_ntlm_of_password() -> None:
    assert md4.ntlm_hex(b"password") == "8846f7eaee8fb117ad06bdd830b7586c"


def test_falls_back_when_openssl_has_no_md4(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(md4, "OPENSSL_MD4", False)
    assert md4.md4_hex(b"abc") == RFC1320[b"abc"]


def test_agrees_with_openssl_when_it_has_md4() -> None:
    try:
        expected = hashlib.new("md4", b"x" * 1000, usedforsecurity=False).hexdigest()
    except ValueError:
        pytest.skip("OpenSSL without MD4")
    assert md4.md4_pure(b"x" * 1000) == expected
