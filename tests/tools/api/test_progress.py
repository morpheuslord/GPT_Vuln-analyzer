"""Live progress from the api tool: spec parsing, planning and every request, without credentials."""

from __future__ import annotations

import httpx
from vuln_app import VulnApp

from gva.tools.api.models import ApiInputs
from gva.tools.api.tool import MAX_REQUEST_WARNINGS, ApiTool
from tests.tools.api.conftest import BASE, ENV, FakeCtx, FakeGuard, full_inputs, make_inputs
from tests.tools.progress_recorder import ProgressRecorder


async def collect(inputs, guard=None, app=None):
    recorder = ProgressRecorder()
    app = app or VulnApp(set())
    tool = ApiTool(transport=httpx.ASGITransport(app=app), env=ENV)
    raw = await tool.collect(inputs, FakeCtx(guard, progress=recorder.reporter))
    return recorder, raw, app


async def test_requests_are_counted_against_the_plan():
    recorder, raw, app = await collect(full_inputs(extra_alice_ids=("abc",)))
    stages = recorder.stages()
    assert any(s.startswith("api: parsing spec vuln_spec.yaml") for s in stages)
    assert any("operations" in s for s in stages)
    assert "api: planning probes" in stages
    planned = next(e for e in recorder.events if e.kind == "stage" and e.message.endswith("requests planned"))
    updates = recorder.updates("requests")
    assert updates[0]["current"] == 0 and updates[0]["total"] == planned.data["requests"]
    final = recorder.final("requests")
    # Every planned request (sent or refused) is counted once; nothing else was planned without state changes.
    assert final["current"] == final["total"] == planned.data["requests"]
    assert final["unit"] == "requests" and final["percent"] == 100.0
    done = [e for e in recorder.events if e.kind == "progress" and e.data["task"] == "requests"][-1]
    assert done.message == f"{len(raw.data['records'])} sent, {len(raw.data['refusals'])} refused or not followed"
    items = [u["item"] for u in updates if u["item"]]
    assert items and all(i.split(" ", 1)[0] in {"GET", "HEAD", "OPTIONS", "POST"} for i in items)
    assert all(" /" in i for i in items)


async def test_items_never_show_tokens_or_queries():
    recorder, _, _ = await collect(full_inputs())
    shown = recorder.text()
    for secret in ENV.values():
        assert secret not in shown
    assert "Bearer" not in shown and "?" not in "".join(u["item"] or "" for u in recorder.updates("requests"))


async def test_follow_ups_raise_the_total():
    guard = FakeGuard(intrusive=True, state_changing=True)
    recorder, raw, _ = await collect(full_inputs(owned=True, allow_state_changing=True), guard=guard)
    planned = next(e for e in recorder.events if e.kind == "stage" and e.message.endswith("requests planned"))
    final = recorder.final("requests")
    assert final["current"] == final["total"]
    assert final["total"] > planned.data["requests"]  # lifecycle follow-ups were added as they came up
    assert len(raw.data["records"]) <= final["total"]


async def test_refusals_become_warnings_and_are_capped():
    # A budget of two requests: everything after the second is refused.
    recorder, raw, _ = await collect(full_inputs(max_requests=2))
    refused = len(raw.data["refusals"])
    assert refused > MAX_REQUEST_WARNINGS
    warnings = recorder.warnings()
    assert sum(w.startswith("api: refused ") for w in warnings) == MAX_REQUEST_WARNINGS
    assert any("request budget exhausted" in w for w in warnings)
    assert warnings[-1].startswith(f"api: {refused - MAX_REQUEST_WARNINGS} more requests")
    assert recorder.final("requests")["current"] == recorder.final("requests")["total"]


async def test_spec_url_fetch_and_failure_are_reported():
    inputs = ApiInputs(base_url=BASE, spec_url=BASE + "/missing.json", identities=make_inputs().identities)
    recorder, raw, _ = await collect(inputs)
    assert "api: fetching spec GET /missing.json" in recorder.stages()
    assert any(w.startswith("api: could not load spec_url") for w in recorder.warnings())
    assert raw.data["spec"] is None


async def test_nothing_sent_is_said_and_no_request_task():
    from tests.tools.api.conftest import FIXTURES

    recorder, raw, app = await collect(ApiInputs(base_url=BASE, spec_path=FIXTURES / "vuln_spec.yaml"))
    assert app.requests == [] and raw.data["records"] == []
    assert any("nothing sent" in s for s in recorder.stages())
    assert "requests" not in recorder.tasks()


async def test_progress_does_not_change_what_is_sent():
    quiet_app, loud_app = VulnApp(set()), VulnApp(set())
    quiet = await ApiTool(transport=httpx.ASGITransport(app=quiet_app), env=ENV).collect(full_inputs(), FakeCtx())
    _, loud, _ = await collect(full_inputs(), app=loud_app)
    assert quiet_app.requests == loud_app.requests
    assert len(quiet.data["records"]) == len(loud.data["records"])
    assert quiet.data["refusals"] == loud.data["refusals"]
