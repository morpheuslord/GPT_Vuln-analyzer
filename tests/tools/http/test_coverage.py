"""Coverage: what an http run says it requested and checked."""

from __future__ import annotations

import httpx
import respx

from gva.tools.http.models import HttpInput
from tests.tools.http.test_tool import mount, run, server


def values(report) -> dict[str, str]:  # type: ignore[no-untyped-def]
    return {i.label: i.value for i in report.coverage.items}


async def test_http_coverage_lists_requests_statuses_headers_and_probes(respx_mock: respx.MockRouter) -> None:
    mount(respx_mock, server("static", {"server": "nginx", "set-cookie": "sid=supersecretvalue; Secure"}))
    _, _, report = await run(HttpInput(url="https://example.com/api?token=abc123secret"))
    cov = report.coverage
    got = values(report)
    probes = 7 + 1  # six look-alike origins, the http origin, and the preflight
    assert got["URLs requested"] == f"{1 + probes} to https://example.com/api"
    assert got["status codes seen"] == f"200 x{1 + probes}"
    assert got["redirects followed"] == "0"
    assert got["security headers checked"].startswith("4 of 10 present: strict-transport-security")
    assert "x-frame-options" in got["security headers missing"]
    assert got["cookies audited"] == "1 Set-Cookie header"
    assert got["CSP"] == "enforced"
    assert got["CORS probes"].startswith(f"{probes} probes (reflect, null,") and got["CORS probes"].endswith(
        f"{probes} answered"
    )
    assert got["body read"] == "2 bytes of application/json"
    assert cov.sample[0] == "HTTP/1.1 200 https://example.com/api"
    assert "server: nginx" in cov.sample
    shown = cov.model_dump_json()
    assert "supersecretvalue" not in shown and "abc123secret" not in shown
    assert cov.empty_reason is None
    assert cov.summary.startswith(f"Sent {1 + probes} requests to https://example.com/api: final status 200")


async def test_http_redirects_and_no_cors(respx_mock: respx.MockRouter) -> None:
    respx_mock.get("https://example.com/old").mock(
        return_value=httpx.Response(301, headers={"location": "https://example.com/new"})
    )
    respx_mock.get("https://example.com/new").mock(return_value=httpx.Response(200, text="ok"))
    _, _, report = await run(HttpInput(url="https://example.com/old", cors_probes=False))
    got = values(report)
    assert got["redirects followed"] == "1"
    assert got["URLs requested"] == "2 to https://example.com/old -> https://example.com/new"
    assert got["CORS probes"] == "not run"


async def test_unreachable_url_sets_empty_reason(respx_mock: respx.MockRouter) -> None:
    respx_mock.get("https://example.com/api").mock(side_effect=httpx.ConnectError("refused"))
    _, _, report = await run(HttpInput(url="https://example.com/api", cors_probes=False))
    cov = report.coverage
    assert cov.empty_reason is not None and cov.empty_reason.startswith("The URL could not be fetched")
    assert values(report)["status codes seen"] == "none"
