"""SafeFetcher: methods, redirects, scope, limits and hostile responses, all through respx."""

from __future__ import annotations

import gzip
import socket
from typing import Any

import httpcore
import httpx
import pytest
import respx

from gva.errors import ScopeViolation
from gva.tools.http.fetcher import MAX_HEADERS, FetchError, PinnedBackend, SafeFetcher
from tests.tools.fakes import FakeContext

URL = "https://example.com/"


def fetcher(allowed: set[str] | None = None, **kw: object) -> SafeFetcher:
    ctx = FakeContext(allowed or {"example.com", "www.example.com"})
    return SafeFetcher(ctx, rps=0, **kw)  # type: ignore[arg-type]


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
async def test_safe_methods_work(method: str, respx_mock: respx.MockRouter) -> None:
    respx_mock.route(method=method, url=URL).respond(200, headers={"content-type": "text/html"}, text="hi")
    record = await fetcher().fetch(method, URL)
    assert record.status == 200 and record.kind == "html"
    assert record.body_excerpt == ("hi" if method == "GET" else "")


@pytest.mark.parametrize(
    "method",
    ["POST", "PUT", "DELETE", "PATCH", "TRACE", "CONNECT", "get", "GET ", "", "PROPFIND", "get\n", "OPTIONS\x00"],
)
async def test_unsafe_methods_refused_without_any_request(method: str, respx_mock: respx.MockRouter) -> None:
    route = respx_mock.route().respond(200)
    with pytest.raises(ScopeViolation):
        await fetcher().fetch(method, URL)
    assert route.call_count == 0


async def test_none_method_refused(respx_mock: respx.MockRouter) -> None:
    with pytest.raises(ScopeViolation):
        await fetcher().fetch(None, URL)  # type: ignore[arg-type]


async def test_user_agent_and_no_credentials(respx_mock: respx.MockRouter) -> None:
    route = respx_mock.get(URL).respond(200)
    await fetcher().fetch("GET", URL)
    sent = route.calls.last.request.headers
    assert sent["user-agent"].startswith("gva/") and "cookie" not in sent and "authorization" not in sent


async def test_redirect_followed_in_scope(respx_mock: respx.MockRouter) -> None:
    respx_mock.get(URL).respond(301, headers={"location": "https://www.example.com/x"})
    respx_mock.get("https://www.example.com/x").respond(200, text="ok", headers={"content-type": "text/plain"})
    record = await fetcher().fetch("GET", URL)
    assert record.status == 200 and record.url.endswith("/x") and record.redirect_chain == [URL]


async def test_redirect_out_of_scope_not_followed(respx_mock: respx.MockRouter) -> None:
    respx_mock.get(URL).respond(302, headers={"location": "https://evil.test/"})
    evil = respx_mock.get("https://evil.test/").respond(200)
    record = await fetcher().fetch("GET", URL)
    assert record.status == 302 and record.blocked_redirect and "evil.test" in record.blocked_redirect
    assert evil.call_count == 0


@pytest.mark.parametrize(
    "target", ["file:///etc/passwd", "gopher://example.com/", "ftp://example.com/", "javascript:alert(1)"]
)
async def test_redirect_to_odd_scheme_blocked(target: str, respx_mock: respx.MockRouter) -> None:
    respx_mock.get(URL).respond(302, headers={"location": target})
    record = await fetcher().fetch("GET", URL)
    assert record.blocked_redirect


async def test_redirect_loop_stops(respx_mock: respx.MockRouter) -> None:
    route = respx_mock.get(URL).respond(302, headers={"location": URL})
    record = await fetcher(max_redirects=3).fetch("GET", URL)
    assert record.status == 302 and route.call_count == 4


async def test_body_truncated_at_cap(respx_mock: respx.MockRouter) -> None:
    respx_mock.get(URL).respond(200, content=b"a" * 10_000_000, headers={"content-type": "text/html"})
    record = await fetcher(max_body=1000).fetch("GET", URL)
    assert len(record.body_excerpt) == 1000 and record.body_truncated


async def test_gzip_bomb_capped_by_decoded_size(respx_mock: respx.MockRouter) -> None:
    bomb = gzip.compress(b"\0" * 50_000_000)
    respx_mock.get(URL).respond(200, content=bomb, headers={"content-encoding": "gzip", "content-type": "text/plain"})
    record = await fetcher(max_body=4096).fetch("GET", URL)
    assert len(record.body_excerpt) == 4096 and record.body_truncated


async def test_invalid_utf8_body_is_replaced(respx_mock: respx.MockRouter) -> None:
    respx_mock.get(URL).respond(200, content=b"\xff\xfe bad", headers={"content-type": "text/html; charset=utf-8"})
    assert "bad" in (await fetcher().fetch("GET", URL)).body_excerpt


async def test_binary_body_not_kept(respx_mock: respx.MockRouter) -> None:
    respx_mock.get(URL).respond(200, content=b"\x89PNG", headers={"content-type": "image/png"})
    assert (await fetcher().fetch("GET", URL)).body_excerpt == ""


async def test_many_headers_capped_and_cookies_kept_masked(respx_mock: respx.MockRouter) -> None:
    headers = [(f"x-h{i}", "v") for i in range(1000)] + [("set-cookie", "a=1"), ("set-cookie", "b=22; Secure")]
    respx_mock.get(URL).mock(return_value=httpx.Response(200, headers=headers))
    record = await fetcher().fetch("GET", URL)
    assert len(record.headers) == MAX_HEADERS and record.set_cookies == ["a=x", "b=xx; Secure"]


async def test_cookie_values_never_stored(respx_mock: respx.MockRouter) -> None:
    secret = "s3cr3t-session-value-123"
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"
    headers = [("set-cookie", f"sid={secret}; HttpOnly"), ("set-cookie", f"jwt={token}"), ("x-a", "1")]
    respx_mock.get(URL).mock(return_value=httpx.Response(200, headers=headers))
    record = await fetcher().fetch("GET", URL)
    dumped = record.model_dump_json()
    assert secret not in dumped and token not in dumped and "hbGci" not in dumped
    assert all(name != "set-cookie" for name, _ in record.headers)
    assert record.set_cookies[0] == "sid=" + "x" * len(secret) + "; HttpOnly"
    # Length and JWT shape survive, which is all the cookie audit reads.
    assert record.set_cookies[1].startswith("jwt=eyJx") and record.set_cookies[1].count(".") == 2


@pytest.mark.parametrize(
    ("line", "expected"),
    [("novalue", "novalue"), ("=v", "=x"), ("a=", "a="), ("a=1=2;x=y", "a=xxx;x=y"), ("a= eyJ.b.c", "a= eyJ.x.x")],
)
def test_mask_cookie_edge_cases(line: str, expected: str) -> None:
    assert SafeFetcher.mask_cookie(line) == expected


async def test_header_names_lowercased_and_values_capped(respx_mock: respx.MockRouter) -> None:
    respx_mock.get(URL).respond(200, headers={"X-Big": "v" * 50_000})
    record = await fetcher().fetch("GET", URL)
    assert record.first("x-big") and len(record.first("x-big") or "") == 8192


async def test_dns_resolving_out_of_scope_refused(respx_mock: respx.MockRouter) -> None:
    ctx = FakeContext({"example.com"}, {"example.com": ["10.0.0.9"]})
    route = respx_mock.get(URL).respond(200)
    with pytest.raises(ScopeViolation):
        await SafeFetcher(ctx, rps=0).fetch("GET", URL)  # type: ignore[arg-type]
    assert route.call_count == 0


async def test_out_of_scope_initial_url_refused(respx_mock: respx.MockRouter) -> None:
    with pytest.raises(ScopeViolation):
        await fetcher().fetch("GET", "https://other.test/")


async def test_network_errors_become_fetch_error(respx_mock: respx.MockRouter) -> None:
    respx_mock.get(URL).mock(side_effect=httpx.ConnectTimeout("slow"))
    with pytest.raises(FetchError):
        await fetcher().fetch("GET", URL)


async def test_rate_limiter_spaces_requests(respx_mock: respx.MockRouter) -> None:
    respx_mock.get(URL).respond(200)
    now = [0.0]
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds

    f = SafeFetcher(FakeContext({"example.com"}), rps=2, sleep=fake_sleep, clock=lambda: now[0])  # type: ignore[arg-type]
    await f.fetch("GET", URL)
    await f.fetch("GET", URL)
    assert slept and abs(slept[0] - 0.5) < 1e-9


class RecordingBackend(httpcore.AsyncNetworkBackend):
    """Stands in for the socket layer: records where a connection would go, then fails it."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, int]] = []

    async def connect_tcp(self, host: str, port: int, timeout: float | None = None, local_address: str | None = None,
                          socket_options: Any = None) -> httpcore.AsyncNetworkStream:  # fmt: skip
        self.calls.append((host, port))
        raise httpcore.ConnectError("test backend never connects")

    async def sleep(self, seconds: float) -> None:
        return None


async def test_pinned_backend_connects_only_to_the_vetted_address() -> None:
    inner = RecordingBackend()
    backend = PinnedBackend(inner)
    backend.pin("Example.com", "93.184.216.34")
    with pytest.raises(httpcore.ConnectError):
        await backend.connect_tcp("example.com", 443)
    assert inner.calls == [("93.184.216.34", 443)]
    with pytest.raises(httpcore.ConnectError, match="not checked against the scope"):
        await backend.connect_tcp("unvetted.test", 443)
    assert len(inner.calls) == 1
    with pytest.raises(httpcore.ConnectError):
        await backend.connect_unix_socket("/var/run/docker.sock")


async def test_pinned_backend_accepts_the_punycode_spelling() -> None:
    inner = RecordingBackend()
    backend = PinnedBackend(inner)
    backend.pin("bücher.example", "93.184.216.34")
    with pytest.raises(httpcore.ConnectError):
        await backend.connect_tcp("xn--bcher-kva.example", 443)
    assert inner.calls == [("93.184.216.34", 443)]


async def test_fetch_connects_to_the_resolved_address_without_its_own_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """DNS rebinding: httpx must use the address the scope check saw, never a second lookup."""

    def no_dns(*a: object, **k: object) -> None:
        raise AssertionError("httpx did its own DNS lookup")

    monkeypatch.setattr(socket, "getaddrinfo", no_dns)
    inner = RecordingBackend()
    ctx = FakeContext({"example.com"}, {"example.com": ["93.184.216.34"]})
    f = SafeFetcher(ctx, rps=0, backend=PinnedBackend(inner))  # type: ignore[arg-type]
    with pytest.raises(FetchError):
        await f.fetch("GET", URL)
    assert inner.calls == [("93.184.216.34", 443)]


async def test_caller_cannot_add_credentials(respx_mock: respx.MockRouter) -> None:
    route = respx_mock.get(URL).respond(200)
    await fetcher().fetch("GET", URL, {"Cookie": "a=b", "AUTHORIZATION": "Bearer x", "Origin": "https://o.invalid"})
    sent = route.calls.last.request.headers
    assert "cookie" not in sent and "authorization" not in sent and sent["origin"] == "https://o.invalid"


async def test_invalid_port_in_url_is_refused(respx_mock: respx.MockRouter) -> None:
    with pytest.raises(ScopeViolation):
        await fetcher().fetch("GET", "https://example.com:99999/")
