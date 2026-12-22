"""The built-in prober against a loopback TLS server, including broken and hostile servers."""

from __future__ import annotations

import ssl
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import pytest

from gva.tools.tls.builtin import NEEDS_TESTSSL, BuiltinProber, LocalRefusal
from gva.tools.tls.profiles import ProfileCatalog
from tests.tools.tls.conftest import TlsServer, make_cert

Factory = Callable[..., TlsServer]
IPS = ["127.0.0.1"]


def prober(profile: str = "intermediate", timeout: float = 3.0) -> BuiltinProber:
    return BuiltinProber(ProfileCatalog.get(profile), timeout)


async def test_tls12_and_13_offered(server_factory: Factory) -> None:
    server = server_factory()
    obs = await prober().probe("localhost", server.port, IPS)
    assert obs.engine == "builtin" and obs.protocols["TLSv1.3"] is True and obs.protocols["TLSv1.2"] is True
    assert obs.ciphers["TLSv1.3"] and obs.ciphers["TLSv1.2"]
    assert any(c.name == "ECDHE-RSA-AES128-GCM-SHA256" for c in obs.ciphers["TLSv1.2"])


async def test_server_pinned_to_tls12(server_factory: Factory) -> None:
    server = server_factory(maximum=ssl.TLSVersion.TLSv1_2)
    obs = await prober().probe("localhost", server.port, IPS)
    assert obs.protocols["TLSv1.3"] is False and obs.protocols["TLSv1.2"] is True


async def test_modern_server_refuses_legacy_hellos(server_factory: Factory) -> None:
    server = server_factory()
    obs = await prober().probe("localhost", server.port, IPS)
    assert obs.protocols["SSLv2"] is None and obs.protocols["SSLv3"] is None
    assert obs.protocols["TLSv1.0"] is False and obs.protocols["TLSv1.1"] is False
    assert not any(s.startswith(("protocol TLSv1.0", "protocol TLSv1.1")) for s in obs.skipped)


async def test_tls10_only_server_found_by_client_hello(server_factory: Factory) -> None:
    server = server_factory(mode="legacy10")
    obs = await prober(timeout=1).probe("localhost", server.port, IPS)
    assert obs.protocols["TLSv1.0"] is True and obs.protocols["TLSv1.1"] is False
    assert obs.protocols["TLSv1.2"] is not True and obs.protocols["TLSv1.3"] is not True
    # The certificate is read from the server's plaintext Certificate message.
    assert obs.certificate is not None and obs.certificate.subject_cn == "localhost"


async def test_legacy_probing_can_be_turned_off(server_factory: Factory) -> None:
    server = server_factory()
    obs = await BuiltinProber(ProfileCatalog.get("intermediate"), 3.0, legacy_protocols=False).probe(
        "localhost", server.port, IPS
    )
    assert obs.protocols["TLSv1.0"] is None and obs.protocols["TLSv1.1"] is None
    assert "protocol TLSv1.0: legacy protocol probing is turned off" in obs.skipped
    assert obs.protocols["TLSv1.2"] is True


async def test_local_refusal_is_skipped_with_reason(server_factory: Factory, monkeypatch: pytest.MonkeyPatch) -> None:
    server = server_factory()
    original = BuiltinProber._context

    def refuse(
        self: BuiltinProber, version: ssl.TLSVersion | None, ciphers: str, verify: bool = False
    ) -> ssl.SSLContext:
        if version == ssl.TLSVersion.TLSv1_3:
            raise LocalRefusal("local OpenSSL cannot speak TLS 1.3")
        return original(self, version, ciphers, verify)

    monkeypatch.setattr(BuiltinProber, "_context", refuse)
    obs = await prober().probe("localhost", server.port, IPS)
    assert obs.protocols["TLSv1.3"] is None
    assert any("TLSv1.3" in s and "local OpenSSL" in s for s in obs.skipped)


def test_contexts_never_allow_below_tls12() -> None:
    for version in (None, ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        ctx = prober()._context(version, "DEFAULT")
        assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


async def test_self_signed_certificate_parsed_and_untrusted(server_factory: Factory) -> None:
    server = server_factory()
    obs = await prober().probe("localhost", server.port, IPS)
    cert = obs.certificate
    assert cert and cert.subject_cn == "localhost" and cert.sans == ["localhost"]
    assert cert.key_type == "RSA" and cert.key_bits == 2048 and "sha256" in (cert.sig_alg or "").lower()
    assert cert.chain_trusted is False and cert.chain_issues
    assert cert.not_after and cert.not_after > datetime.now(UTC)


async def test_expired_certificate_is_parsed(server_factory: Factory, tmp_path: Path) -> None:
    files = make_cert(tmp_path, days=30, start_days=-400, name="old")
    obs = await prober().probe("localhost", server_factory(cert=files).port, IPS)
    assert obs.certificate and obs.certificate.not_after and obs.certificate.not_after < datetime.now(UTC)


async def test_weak_rsa_key_is_parsed(server_factory: Factory, tmp_path: Path) -> None:
    files = make_cert(tmp_path, key_bits=1024, name="weak")
    obs = await prober().probe("localhost", server_factory(cert=files).port, IPS)
    assert obs.certificate and obs.certificate.key_bits == 1024


async def test_connection_refused_gives_skipped_not_exception() -> None:
    obs = await prober(timeout=1).probe("localhost", 1, IPS)
    assert all(v is None for v in obs.protocols.values()) and any(
        "nothing could be negotiated" in s for s in obs.skipped
    )


@pytest.mark.parametrize("mode", ["silent", "garbage", "close", "reset"])
async def test_hostile_servers_do_not_break_the_prober(server_factory: Factory, mode: str) -> None:
    server = server_factory(mode=mode)
    obs = await prober(timeout=0.5).probe("localhost", server.port, IPS)
    assert all(v is not True for v in obs.protocols.values()) and obs.certificate is None


async def test_connection_budget_respected(server_factory: Factory) -> None:
    server = server_factory()
    await prober("old").probe("localhost", server.port, IPS)
    assert server.accepts <= BuiltinProber.MAX_CONNECTIONS


async def test_hsts_header_read(server_factory: Factory) -> None:
    server = server_factory(hsts="max-age=31536000; includeSubDomains; preload")
    obs = await prober().probe("localhost", server.port, IPS)
    assert (obs.hsts_max_age, obs.hsts_include_subdomains, obs.hsts_preload) == (31_536_000, True, True)


async def test_no_hsts_header_reads_as_zero(server_factory: Factory) -> None:
    obs = await prober().probe("localhost", server_factory().port, IPS)
    assert obs.hsts_max_age == 0


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("max-age=31536000", (31_536_000, False, False)),
        ("max-age=abc", (None, False, False)),
        ("max-age=-1", (None, False, False)),
        ("max-age=10; max-age=0", (10, False, False)),
        ("MAX-AGE=5; INCLUDESUBDOMAINS; PRELOAD;", (5, True, True)),
        ('max-age="300"', (300, False, False)),
        ("max-age=" + "9" * 40, (None, False, False)),
        ("", (None, False, False)),
        ("x" * 50_000, (None, False, False)),
    ],
)
def test_parse_hsts(value: str, expected: tuple[int | None, bool, bool]) -> None:
    assert BuiltinProber.parse_hsts(value) == expected


async def test_skipped_lists_every_unperformed_check(server_factory: Factory) -> None:
    obs = await prober().probe("localhost", server_factory().port, IPS)
    for check in NEEDS_TESTSSL:
        assert f"{check}: requires testssl.sh" in obs.skipped
    assert obs.vulnerabilities["HEARTBLEED"].vulnerable is None and obs.vulnerabilities["ROBOT"].vulnerable is None


async def test_ip_target_without_sni(server_factory: Factory, tmp_path: Path) -> None:
    files = make_cert(tmp_path, sans=("localhost",), name="ip")
    obs = await prober().probe("127.0.0.1", server_factory(cert=files).port, IPS)
    assert obs.protocols["TLSv1.2"] is True
