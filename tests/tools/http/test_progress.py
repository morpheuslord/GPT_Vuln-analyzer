"""Live progress from the http tool: fetch stages, CORS probes counted, failures as warnings."""

from __future__ import annotations

import httpx
import respx

from gva.tools.http.cors import CorsProber
from gva.tools.http.models import HttpInput
from gva.tools.http.tool import HttpTool
from tests.tools.fakes import FakeContext, FakeStandards
from tests.tools.http.test_tool import SAFE, URL, mount, server
from tests.tools.progress_recorder import ProgressRecorder


async def collect(inputs: HttpInput | None = None) -> tuple[dict, ProgressRecorder]:  # type: ignore[type-arg]
    context = FakeContext({"example.com"})
    recorder = ProgressRecorder()
    context.progress = recorder.reporter
    raw = await HttpTool(FakeStandards()).collect(inputs or HttpInput(url=URL), context)  # type: ignore[arg-type]
    return raw.data, recorder


def probe_count(url: str = URL) -> int:
    return len(CorsProber(None).origins(url, [])) + 1  # type: ignore[arg-type]


async def test_fetch_and_cors_probes_are_reported(respx_mock: respx.MockRouter) -> None:
    mount(respx_mock, server("reflect"))
    _, recorder = await collect()
    stages = recorder.stages()
    assert stages[:2] == [f"http: fetching {URL}", f"http: {URL} answered 200 after 0 redirect(s)"]
    assert f"http: sending {probe_count()} CORS probe(s)" in stages
    final = recorder.final("CORS probes")
    assert final["total"] == final["current"] == probe_count() and final["unit"] == "requests"
    items = recorder.items("CORS probes")
    assert items[0] == "reflect" and items[-1] == "preflight" and len(items) == probe_count()
    assert recorder.warnings() == []


async def test_query_string_never_shows(respx_mock: respx.MockRouter) -> None:
    mount(respx_mock, server("static"))
    _, recorder = await collect(HttpInput(url=URL + "?token=SECRET123", cors_probes=False))
    assert recorder.stages()[0] == f"http: fetching {URL}"
    assert not any("SECRET123" in e.message or "SECRET123" in str(e.data) for e in recorder.events)
    assert "CORS probes" not in recorder.tasks()


async def test_unreachable_url_is_a_warning(respx_mock: respx.MockRouter) -> None:
    respx_mock.route(host="example.com").mock(side_effect=httpx.ConnectError("refused"))
    data, recorder = await collect()
    assert data["error"]
    assert recorder.warnings() == [f"http: {URL} could not be fetched (ConnectError)"]
    assert "CORS probes" not in recorder.tasks()


async def test_cors_probes_stop_after_repeated_failures(respx_mock: respx.MockRouter) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("origin"):
            raise httpx.ReadTimeout("slow", request=request)
        return httpx.Response(200, headers=SAFE, text="{}")

    respx_mock.route(host="example.com").mock(side_effect=handler)
    _, recorder = await collect()
    warnings = recorder.warnings()
    assert warnings.count("http: CORS probe reflect failed (ReadTimeout)") == 1
    assert sum(w.startswith("http: CORS probe ") for w in warnings) == CorsProber.MAX_ERRORS
    assert f"http: CORS probes stopped after {CorsProber.MAX_ERRORS} failed requests" in warnings
    assert "http: CORS preflight failed (ReadTimeout)" in warnings
    final = recorder.final("CORS probes")
    assert final["current"] == final["total"] == CorsProber.MAX_ERRORS + 1


async def test_nonce_policy_gets_a_second_get_stage(respx_mock: respx.MockRouter) -> None:
    mount(respx_mock, server("static", {"content-security-policy": "script-src 'nonce-abc'"}))
    data, recorder = await collect(HttpInput(url=URL, cors_probes=False))
    assert data["second"] is not None
    assert "http: second GET to check whether the CSP nonce changes" in recorder.stages()
