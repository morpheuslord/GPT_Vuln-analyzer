"""Bearer auth and the bind policy: good, bad, hostile."""

from __future__ import annotations

import hmac

import pytest
from pydantic import SecretStr

from gva.errors import ConfigError
from gva.interfaces.api.app import create_app
from gva.interfaces.api.auth import BindPolicy
from tests.interfaces.api.conftest import TOKEN, Rig


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost", "127.5.5.5", "[::1]"])
def test_loopback_without_token_allowed(host: str) -> None:
    BindPolicy.check(host, None)


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "10.0.0.5", "example.com", "", "192.168.1.1"])
def test_non_loopback_without_token_refused(host: str) -> None:
    with pytest.raises(ConfigError):
        BindPolicy.check(host, None)


def test_empty_token_counts_as_unset() -> None:
    with pytest.raises(ConfigError):
        BindPolicy.check("0.0.0.0", SecretStr(""))


def test_non_loopback_with_token_allowed() -> None:
    BindPolicy.check("0.0.0.0", SecretStr("x"))


def test_create_app_refuses_unauthenticated_public_bind(rig: Rig) -> None:
    with pytest.raises(ConfigError):
        create_app(rig.settings, rig.runner, rig.engine, rig.db, rig.registry, host="0.0.0.0")  # type: ignore[arg-type]


def test_loopback_without_token_needs_no_header(rig: Rig) -> None:
    assert rig.client.get("/tools").status_code == 200


def test_token_enforced_on_loopback(rig_factory) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(TOKEN)
    assert rig.client.get("/tools").status_code == 401
    assert rig.client.get("/tools", headers=rig.headers).status_code == 200


def test_all_failures_look_the_same(rig_factory) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(TOKEN)
    attempts = [
        {},
        {"Authorization": "Bearer nope"},
        {"Authorization": "Basic " + TOKEN},
        {"Authorization": TOKEN},
        {"Authorization": "Bearer"},
    ]
    bodies = []
    for headers in attempts:
        res = rig.client.get("/tools", headers=headers)
        assert res.status_code == 401
        assert res.headers["www-authenticate"] == "Bearer"
        bodies.append(res.json())
    assert all(b == bodies[0] and b["code"] == "unauthorized" for b in bodies)


def test_scheme_is_case_insensitive(rig_factory) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(TOKEN)
    assert rig.client.get("/tools", headers={"Authorization": f"bearer {TOKEN}"}).status_code == 200


def test_token_in_query_string_not_accepted(rig_factory) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(TOKEN)
    assert rig.client.get(f"/tools?token={TOKEN}").status_code == 401


def test_non_ascii_and_huge_headers_do_not_crash(rig_factory) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(TOKEN)
    assert rig.client.get("/tools", headers={"Authorization": "Bearer caf\u00e9".encode()}).status_code == 401
    assert rig.client.get("/tools", headers={"Authorization": "Bearer " + "a" * 100_000}).status_code == 401


def test_constant_time_compare_used(rig_factory, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(TOKEN)
    calls: list[tuple[bytes, bytes]] = []
    real = hmac.compare_digest

    def spy(a: bytes, b: bytes) -> bool:
        calls.append((a, b))
        return real(a, b)

    monkeypatch.setattr("gva.interfaces.api.auth.hmac.compare_digest", spy)
    rig.client.get("/tools", headers=rig.headers)
    assert calls


def test_health_open_with_minimal_body_when_token_set(rig_factory) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(TOKEN)
    body = rig.client.get("/health").json()
    assert body["auth_required"] is True
    assert body["tools"] == {} and body["problems"] == []
    detailed = rig.client.get("/health", headers=rig.headers).json()
    assert detailed["tools"] == {"echo": "ok"}


def test_openapi_requires_token_and_never_contains_it(rig_factory) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(TOKEN)
    assert rig.client.get("/openapi.json").status_code == 401
    assert TOKEN not in rig.client.get("/openapi.json", headers=rig.headers).text


def test_health_ok_without_auth_on_tokenless_server(rig: Rig) -> None:
    body = rig.client.get("/health").json()
    assert body["auth_required"] is False and body["tools"] == {"echo": "ok"}
    assert body["status"] == "degraded" and any("LLM provider" in p for p in body["problems"])


def test_health_survives_a_broken_provider_layer(rig_factory) -> None:  # type: ignore[no-untyped-def]
    def broken() -> list[str]:
        raise NotImplementedError("providers not built yet")

    rig = rig_factory(providers_usable=broken)
    assert rig.client.get("/health").status_code == 200


def test_health_ok_when_tools_and_providers_are_fine(rig_factory) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(providers_usable=lambda: ["claude"])
    body = rig.client.get("/health").json()
    assert body["status"] == "ok" and body["providers_usable"] == ["claude"] and body["problems"] == []


@pytest.mark.parametrize("host", ["[::1]", "::1", "localhost", "127.0.0.2"])
def test_loopback_bind_host_is_an_accepted_host_header(rig_factory, host: str) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(host=host)
    header = host if host.startswith("[") or ":" not in host else f"[{host}]"
    assert rig.client.get("/tools", headers={"host": f"{header}:8000"}).status_code == 200
