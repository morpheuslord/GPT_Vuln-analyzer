"""Profile catalogue and TLS input validation."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from gva.errors import ConfigError
from gva.tools.tls.models import TlsInput
from gva.tools.tls.profiles import IANA_TO_OPENSSL, OPENSSL_TO_IANA, ProfileCatalog


@pytest.mark.parametrize("name", ["modern", "intermediate", "old"])
def test_profiles_load_with_version(name: str) -> None:
    profile = ProfileCatalog.get(name)
    assert profile.name == name and profile.version == "5.7"


def test_unknown_profile_rejected() -> None:
    with pytest.raises(ConfigError):
        ProfileCatalog.get("ultra")
    with pytest.raises(ConfigError):
        ProfileCatalog.get("")


def test_profiles_nest() -> None:
    modern, inter, old = (ProfileCatalog.get(n) for n in ("modern", "intermediate", "old"))
    assert modern.protocols < inter.protocols < old.protocols
    assert set(inter.tls12_ciphers) < set(old.tls12_ciphers)
    assert not modern.tls12_ciphers


def test_every_profile_cipher_has_an_iana_name() -> None:
    for name in ProfileCatalog.names():
        for cipher in ProfileCatalog.get(name).tls12_ciphers:
            assert cipher in OPENSSL_TO_IANA
    assert IANA_TO_OPENSSL["TLS_RSA_WITH_3DES_EDE_CBC_SHA"] == "DES-CBC3-SHA"


def test_allows_suite_accepts_both_spellings() -> None:
    inter = ProfileCatalog.get("intermediate")
    assert inter.allows_suite("ECDHE-RSA-AES128-GCM-SHA256")
    assert inter.allows_suite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
    assert inter.allows_suite("TLS_AES_256_GCM_SHA384")
    assert not inter.allows_suite("DES-CBC3-SHA")
    assert not inter.allows_suite("")


@pytest.mark.parametrize(
    ("target", "host", "port"),
    [
        ("example.com", "example.com", 443),
        ("Example.COM.", "example.com", 443),
        ("example.com:8443", "example.com", 8443),
        ("https://example.com", "example.com", 443),
        ("https://example.com:9443/path", "example.com", 9443),
        ("[::1]:8443", "::1", 8443),
        ("[2001:db8::1]", "2001:db8::1", 443),
        ("93.184.216.34", "93.184.216.34", 443),
    ],
)
def test_target_parsing(target: str, host: str, port: int) -> None:
    parsed = TlsInput(target=target)
    assert (parsed.host, parsed.port) == (host, port)


@pytest.mark.parametrize(
    "target",
    ["", " ", "-oProxyCommand=x", "a b", "a\nb", "a;rm -rf /", "user:pw@host", "http://example.com", "host:0",
     "host:65536", "host:abc", "[::1", "[zz]", "a" * 400, "ex\x00ample.com", "$(id).example.com", "`id`"],
)  # fmt: skip
def test_bad_targets_rejected(target: str) -> None:
    with pytest.raises(ValidationError):
        TlsInput(target=target)


@pytest.mark.parametrize("port", [0, 65536, -1])
def test_bad_port_rejected(port: int) -> None:
    with pytest.raises(ValidationError):
        TlsInput(target="example.com", port=port)
