"""Starting runs: validation, background execution, secrets, limits."""

from __future__ import annotations

import asyncio
import logging

import pytest

from gva.errors import ConfigError, ScopeViolation
from tests.interfaces.api.conftest import TOKEN, Rig

WORKFLOW = "version: 1\nname: wf\nsteps:\n  - id: a\n    tool: echo\n    with: {target: example.com}\n"


def test_get_tools_lists_status_and_schema(rig: Rig) -> None:
    (tool,) = rig.client.get("/tools").json()
    assert tool["name"] == "echo" and tool["status"] == "ok" and tool["tier"] == "safe_active"
    assert "target" in tool["input_schema"]["properties"]


def test_post_scan_accepts_and_run_succeeds(rig: Rig) -> None:
    res = rig.scan()
    assert res.status_code == 202
    body = res.json()
    rid = body["run_id"]
    assert body["status_url"] == f"/runs/{rid}" and body["events_url"].endswith("/events")
    done = rig.finish(rid)
    assert done["state"] == "succeeded" and done["exit_code"] == 0
    assert done["finding_counts"] == {"DET_ONLY": 2} and done["hypothesis_count"] == 1
    assert rid in rig.db.runs


def test_runner_called_non_interactive_with_server_run_id(rig: Rig) -> None:
    rid = rig.scan(providers=["openai"], llm_mode="off").json()["run_id"]
    rig.finish(rid)
    call = rig.runner.calls[0]
    assert call["interactive"] is False and call["run_id"] == rid and call["providers"] == ["openai"]


def test_run_goes_through_running_state(rig: Rig) -> None:
    rig.runner.gate = asyncio.Event()
    rid = rig.scan().json()["run_id"]
    assert rig.client.get(f"/runs/{rid}").json()["state"] in ("queued", "running")
    rig.client.portal.call(rig.runner.gate.set)  # type: ignore[union-attr]
    assert rig.finish(rid)["state"] == "succeeded"


def test_failed_run_records_sanitised_error(rig: Rig) -> None:
    rig.runner.fail = ConfigError("bad \x1b[31mthing\x07")
    done = rig.finish(rig.scan().json()["run_id"])
    assert done["state"] == "failed" and done["exit_code"] == 2
    assert done["error"] == {"code": "config_error", "detail": "bad [31mthing"}


def test_unexpected_crash_is_generic_and_exit_3(rig: Rig) -> None:
    rig.runner.fail = RuntimeError("secret internals /etc/passwd")
    done = rig.finish(rig.scan().json()["run_id"])
    assert done["exit_code"] == 3 and "passwd" not in str(done)


def test_scope_violation_during_run_is_recorded(rig: Rig) -> None:
    rig.runner.fail = ScopeViolation("10.0.0.1 is denied")
    assert rig.finish(rig.scan().json()["run_id"])["error"]["code"] == "scope_violation"


def test_unknown_tool_404(rig: Rig) -> None:
    res = rig.scan(tool="nope")
    assert res.status_code == 404 and res.json()["code"] == "not_found"


def test_broken_tool_503(rig: Rig) -> None:
    rig.registry.tool.available = False
    res = rig.scan()
    assert res.status_code == 503 and res.json()["code"] == "tool_unavailable"
    rig.registry.tool.available = True


@pytest.mark.parametrize("body", [{"inputs": {"target": 5}, "target": None}, {"unknown_field": 1}, {"tool": ""}, {"findings": {"findings": []}, "findings_run_id": "x"}])
def test_bad_bodies_422(rig: Rig, body: dict) -> None:  # type: ignore[type-arg]
    res = rig.client.post("/scans", json={"tool": "echo", "scope": {}, **body})
    assert res.status_code == 422 and res.json()["code"] == "validation_error"


def test_scan_without_scope_or_target_422(rig: Rig) -> None:
    assert rig.client.post("/scans", json={"tool": "echo", "inputs": {"target": "x"}}).status_code == 422


def test_malformed_json_422(rig: Rig) -> None:
    res = rig.client.post("/scans", content=b"{not json", headers={"content-type": "application/json"})
    assert res.status_code == 422


def test_oversized_body_413(rig_factory) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(max_body=200)
    res = rig.client.post("/scans", json={"tool": "echo", "inputs": {"target": "a" * 5000}})
    assert res.status_code == 413 and res.json()["code"] == "payload_too_large"


def test_unknown_findings_run_404(rig: Rig) -> None:
    assert rig.scan(findings_run_id="r-missing").status_code == 404


def test_findings_run_id_loads_recorded_findings(rig: Rig) -> None:
    first = rig.scan().json()["run_id"]
    rig.finish(first)
    rig.finish(rig.scan(findings_run_id=first).json()["run_id"])
    assert len(rig.runner.calls[1]["findings_input"].findings) == 2


def test_max_concurrent_runs_429(rig_factory) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(max_concurrent=1)
    rig.runner.gate = asyncio.Event()
    assert rig.scan().status_code == 202
    res = rig.scan()
    assert res.status_code == 429 and res.json()["code"] == "too_many_runs"
    rig.client.portal.call(rig.runner.gate.set)  # type: ignore[union-attr]


def test_mfa_token_reaches_runner_but_leaks_nowhere(rig_factory, caplog) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory()
    caplog.set_level(logging.DEBUG)
    rig.runner.fail = ConfigError("failed using hunter2-code")
    res = rig.scan(mfa_token="hunter2-code")
    rid = res.json()["run_id"]
    status = rig.finish(rid)
    stream = rig.client.get(f"/runs/{rid}/events").text
    assert rig.runner.calls[0]["inputs"].mfa_token == "hunter2-code"
    for visible in (res.text, str(status), stream, caplog.text, rig.client.get("/openapi.json").text):
        assert "hunter2-code" not in visible


def test_mfa_token_is_secret_str_in_schema(rig: Rig) -> None:
    schema = rig.client.get("/openapi.json").json()["components"]["schemas"]["ScanRequest"]
    assert schema["properties"]["mfa_token"]["anyOf"][0].get("format") == "password"


def test_workflow_from_yaml_text(rig: Rig) -> None:
    res = rig.client.post("/workflows/runs", json={"workflow": WORKFLOW, "inputs": {"a": 1}})
    assert res.status_code == 202
    done = rig.finish(res.json()["run_id"])
    assert done["kind"] == "workflow" and done["name"] == "wf"
    assert rig.engine.calls[0]["inputs"] == {"a": 1} and rig.engine.calls[0]["interactive"] is False


def test_workflow_from_path_inside_root(rig: Rig, tmp_path) -> None:  # type: ignore[no-untyped-def]
    (tmp_path / "w.yaml").write_text(WORKFLOW)
    assert rig.client.post("/workflows/runs", json={"workflow_path": str(tmp_path / "w.yaml")}).status_code == 202


@pytest.mark.parametrize("path", ["/etc/passwd", "../../etc/shadow", "missing.yaml", "\x00", "a" * 5000])
def test_workflow_path_outside_or_missing_404(rig: Rig, path: str) -> None:
    assert rig.client.post("/workflows/runs", json={"workflow_path": path}).status_code == 404


def test_workflow_path_symlink_escape_404(rig: Rig, tmp_path) -> None:  # type: ignore[no-untyped-def]
    outside = tmp_path.parent / "outside.yaml"
    outside.write_text(WORKFLOW)
    (tmp_path / "link.yaml").symlink_to(outside)
    assert rig.client.post("/workflows/runs", json={"workflow_path": str(tmp_path / "link.yaml")}).status_code == 404


def test_workflow_needs_exactly_one_source(rig: Rig) -> None:
    assert rig.client.post("/workflows/runs", json={}).status_code == 422
    assert rig.client.post("/workflows/runs", json={"workflow": WORKFLOW, "workflow_path": "x.yaml"}).status_code == 422


def test_bad_workflow_yaml_400(rig: Rig) -> None:
    res = rig.client.post("/workflows/runs", json={"workflow": "version: 1\nname: x\nsteps: []\n"})
    assert res.status_code in (400, 422)


def test_get_run_unknown_and_hostile_ids(rig: Rig) -> None:
    for rid in ("r-nope", "..%2Fetc", "x" * 200, "%00", "r%20x"):
        assert rig.client.get(f"/runs/{rid}").status_code == 404


def test_list_runs_newest_first_with_filters(rig: Rig) -> None:
    ids = [rig.scan().json()["run_id"] for _ in range(3)]
    for i in ids:
        rig.finish(i)
    listed = [r["run_id"] for r in rig.client.get("/runs").json()]
    assert listed == ids[::-1]
    assert len(rig.client.get("/runs?limit=2").json()) == 2
    assert rig.client.get("/runs?kind=workflow").json() == []
    assert rig.client.get("/runs?state=bogus").status_code == 422
    assert rig.client.get("/runs?limit=0").status_code == 422
    assert rig.client.get("/runs?limit=501").status_code == 422


def test_runs_require_token(rig_factory) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(TOKEN)
    assert rig.client.post("/scans", json={"tool": "echo"}).status_code == 401
    assert rig.client.get("/runs").status_code == 401
