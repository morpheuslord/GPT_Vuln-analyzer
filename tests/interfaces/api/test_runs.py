"""Starting runs: validation, background execution, secrets, limits."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr

from gva.errors import ConfigError, PromptRequired, ScopeViolation, ToolUnavailable
from gva.scope import SafetyTier
from tests.interfaces.api.conftest import DENIED_TARGET, TOKEN, PlainInput, Rig, asgi_request, settled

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


@pytest.mark.parametrize(
    "body",
    [
        {"inputs": {"target": 5}, "target": None},
        {"unknown_field": 1},
        {"tool": ""},
        {"findings": {"findings": []}, "findings_run_id": "x"},
    ],
)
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
    rig.registry.tool.spec.consumes_findings = True
    for rid in ("r-missing", "../etc", "x" * 100):
        assert rig.scan(findings_run_id=rid).status_code == 404
    assert rig.runner.calls == []


def test_findings_run_id_of_run_with_no_findings_is_empty_not_missing(rig: Rig) -> None:
    rig.registry.tool.spec.consumes_findings = True
    rig.runner.findings = []
    first = rig.scan().json()["run_id"]
    rig.finish(first)
    rig.finish(rig.scan(findings_run_id=first).json()["run_id"])
    assert rig.runner.calls[1]["findings_input"].findings == []


def test_findings_run_id_loads_recorded_findings(rig: Rig) -> None:
    rig.registry.tool.spec.consumes_findings = True
    first = rig.scan().json()["run_id"]
    rig.finish(first)
    rig.finish(rig.scan(findings_run_id=first).json()["run_id"])
    assert len(rig.runner.calls[1]["findings_input"].findings) == 2


def test_findings_for_a_tool_that_takes_none_422(rig: Rig) -> None:
    res = rig.scan(findings={"findings": []})
    assert res.status_code == 422 and rig.runner.calls == []


def test_max_concurrent_runs_429(rig_factory) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(max_concurrent=1)
    rig.runner.gate = asyncio.Event()
    assert rig.scan().status_code == 202
    res = rig.scan()
    assert res.status_code == 429 and res.json()["code"] == "too_many_runs"
    rig.client.portal.call(rig.runner.gate.set)  # type: ignore[union-attr]


def test_mfa_token_reaches_runner_as_secret_str(rig: Rig) -> None:
    rid = rig.scan(mfa_token="hunter2-code").json()["run_id"]
    # The fake runner asserts it got a SecretStr; had it not, the run would have failed.
    assert rig.finish(rid)["state"] == "succeeded"
    token = rig.runner.calls[0]["inputs"].mfa_token
    assert isinstance(token, SecretStr) and token.get_secret_value() == "hunter2-code"
    assert "hunter2-code" not in repr(rig.runner.calls[0]["inputs"])


def test_mfa_token_leaks_nowhere(rig_factory, caplog) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory()
    caplog.set_level(logging.DEBUG)
    rig.runner.fail = ConfigError("failed using hunter2-code")
    res = rig.scan(mfa_token="hunter2-code")
    rid = res.json()["run_id"]
    status = rig.finish(rid)
    stream = rig.client.get(f"/runs/{rid}/events").text
    assert status["error"]["detail"] == "failed using ***"
    for visible in (res.text, str(status), stream, caplog.text, rig.client.get("/openapi.json").text):
        assert "hunter2-code" not in visible


def test_mfa_token_kept_out_of_crash_logs(rig_factory, caplog) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory()
    caplog.set_level(logging.DEBUG)
    rig.runner.fail = RuntimeError("boto said hunter2-code is wrong")
    done = rig.finish(rig.scan(mfa_token="hunter2-code").json()["run_id"])
    assert done["error"]["code"] == "internal_error"
    assert "RuntimeError" in caplog.text and "hunter2-code" not in caplog.text


def test_mfa_token_inside_inputs_refused(rig: Rig) -> None:
    res = rig.client.post("/scans", json={"tool": "echo", "target": "example.com", "inputs": {"mfa_token": "123456"}})
    assert res.status_code == 422 and "123456" not in res.text and rig.runner.calls == []


def test_mfa_token_for_tool_without_the_field_refused(rig: Rig) -> None:
    rig.registry.tool.spec.input_model = PlainInput
    res = rig.client.post("/scans", json={"tool": "echo", "scope": {}, "mfa_token": "123456"})
    assert res.status_code == 422 and "mfa_token" in res.json()["detail"] and "123456" not in res.text


def test_workflow_mfa_token_reaches_engine_and_leaks_nowhere(rig: Rig) -> None:
    res = rig.client.post("/workflows/runs", json={"workflow": WORKFLOW, "mfa_token": "otp-424242"})
    assert res.status_code == 202
    status = rig.finish(res.json()["run_id"])
    sent = rig.engine.calls[0]["inputs"]
    assert set(sent) == {"mfa_token"}
    assert isinstance(sent["mfa_token"], SecretStr)
    assert sent["mfa_token"].get_secret_value() == "otp-424242"
    assert "otp-424242" not in res.text + str(status)


def test_validation_errors_do_not_echo_inputs(rig: Rig) -> None:
    tool_input = rig.client.post("/scans", json={"tool": "echo", "inputs": {"target": {"x": "ECHO-ME-1"}}, "scope": {}})
    request_body = rig.client.post("/scans", json={"tool": "echo", "target": "a", "llm_mode": "ECHO-ME-2"})
    for res in (tool_input, request_body):
        assert res.status_code == 422 and "ECHO-ME" not in res.text
        assert ": " in res.json()["detail"]  # field path, then pydantic's message


def test_target_and_primary_input_both_set_422(rig: Rig) -> None:
    res = rig.client.post("/scans", json={"tool": "echo", "target": "a.example", "inputs": {"target": "b.example"}})
    assert res.status_code == 422 and rig.runner.calls == []


def test_scope_violation_403_and_run_not_started(rig: Rig) -> None:
    res = rig.scan(target=DENIED_TARGET)
    assert res.status_code == 403 and res.json()["code"] == "scope_violation"
    assert rig.runner.calls == [] and rig.client.get("/runs").json() == []


def test_intrusive_without_flag_rejected(rig: Rig) -> None:
    rig.registry.tool.spec.tier = SafetyTier.INTRUSIVE
    res = rig.scan()
    assert res.status_code == 403 and rig.runner.calls == []
    assert rig.scan(allow_intrusive=True).status_code == 202


@pytest.mark.parametrize(
    ("error", "status", "code"),
    [
        (ScopeViolation("out of scope"), 403, "scope_violation"),
        (ConfigError("bad setting"), 400, "config_error"),
        (ToolUnavailable("nmap missing"), 503, "tool_unavailable"),
        (PromptRequired("need a code"), 428, "prompt_required"),
    ],
)
def test_gva_errors_map_to_status(rig: Rig, error: Exception, status: int, code: str) -> None:
    rig.registry.tool.raise_on_check = error
    res = rig.scan()
    assert res.status_code == status and res.json() == {"code": code, "detail": str(error)}


def test_control_chars_in_error_text_stripped(rig: Rig) -> None:
    rig.registry.tool.raise_on_check = ConfigError("bad\x1b[31m value\u202e\u200b\x00 here")
    assert rig.scan().json()["detail"] == "bad[31m value here"


def test_chunked_oversized_body_413(rig_factory) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(max_body=200)
    chunks = iter([b'{"tool": "echo", "inputs": {"target": "', b"a" * 300, b'"}}'])
    res = rig.client.post("/scans", content=chunks, headers={"content-type": "application/json"})
    assert res.status_code == 413 and res.json()["code"] == "payload_too_large"


def test_chunked_body_under_the_cap_is_accepted(rig: Rig) -> None:
    chunks = iter([b'{"tool": "echo", ', b'"target": "example.com", ', b'"scope": {}}'])
    assert rig.client.post("/scans", content=chunks, headers={"content-type": "application/json"}).status_code == 202


@pytest.mark.parametrize(
    "content_type", [None, "text/plain", "application/x-www-form-urlencoded", "multipart/form-data"]
)
def test_tokenless_server_needs_json_content_type(rig: Rig, content_type: str | None) -> None:
    body = json.dumps({"tool": "echo", "target": "example.com", "scope": {}}).encode()
    headers = {"content-type": content_type} if content_type else {}
    res = rig.client.post("/scans", content=body, headers=headers)
    assert res.status_code == 415 and res.json()["code"] == "unsupported_media_type"
    assert rig.runner.calls == []


def test_json_content_type_with_charset_accepted(rig: Rig) -> None:
    body = json.dumps({"tool": "echo", "target": "example.com", "scope": {}}).encode()
    res = rig.client.post("/scans", content=body, headers={"content-type": "Application/JSON; charset=utf-8"})
    assert res.status_code == 202


def test_content_type_rule_off_when_token_set(rig_factory) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(TOKEN)
    res = rig.client.post("/scans", content=b"{}", headers={**rig.headers, "content-type": "text/plain"})
    assert res.status_code != 415


@pytest.mark.parametrize("host", ["evil.example", "127.0.0.1.evil.example", "localhost.attacker.test", "10.0.0.5"])
def test_tokenless_server_refuses_foreign_host_header(rig: Rig, host: str) -> None:
    assert rig.client.get("/tools", headers={"host": host}).status_code == 400
    res = rig.client.post("/scans", json={"tool": "echo", "target": "example.com", "scope": {}}, headers={"host": host})
    assert res.status_code == 400 and rig.runner.calls == []


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.1:8000", "localhost", "localhost:8000", "[::1]:8000"])
def test_tokenless_server_accepts_loopback_host_header(rig: Rig, host: str) -> None:
    assert rig.client.get("/tools", headers={"host": host}).status_code == 200


def test_token_server_accepts_any_host_header(rig_factory) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(TOKEN, host="0.0.0.0")
    assert rig.client.get("/tools", headers={**rig.headers, "host": "gva.lan:8000"}).status_code == 200


def test_explicit_allowed_hosts_win(rig_factory) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(TOKEN, allowed_hosts=["gva.internal"])
    assert rig.client.get("/tools", headers={**rig.headers, "host": "other.lan"}).status_code == 400
    assert rig.client.get("/tools", headers={**rig.headers, "host": "gva.internal"}).status_code == 200


def test_cors_preflight_allows_only_get_and_post(rig_factory) -> None:  # type: ignore[no-untyped-def]
    rig = rig_factory(TOKEN, cors_origins=["https://ui.example"])
    preflight = {"origin": "https://ui.example", "access-control-request-method": "POST"}
    ok = rig.client.options("/scans", headers=preflight)
    assert ok.status_code == 200
    assert {m.strip() for m in ok.headers["access-control-allow-methods"].split(",")} == {"GET", "POST"}
    for method in ("DELETE", "PUT", "PATCH"):
        assert (
            rig.client.options("/scans", headers={**preflight, "access-control-request-method": method}).status_code
            == 400
        )


def test_no_cors_headers_by_default(rig: Rig) -> None:
    res = rig.client.get("/tools", headers={"origin": "https://evil.example"})
    assert "access-control-allow-origin" not in res.headers


def test_wildcard_cors_with_token_refused(rig: Rig) -> None:
    from gva.interfaces.api.app import create_app
    from gva.settings import Settings

    with pytest.raises(ConfigError):
        create_app(
            Settings(api_token=SecretStr(TOKEN)), rig.runner, rig.engine, rig.db, rig.registry, cors_origins=["*"]
        )  # type: ignore[arg-type]


def test_shutdown_cancels_running_tasks(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.runner.gate = asyncio.Event()
    with rig.client:
        rid = rig.scan().json()["run_id"]
        assert rig.client.get(f"/runs/{rid}").json()["state"] in ("queued", "running")
    record = rig.manager.get(rid)
    assert record.state == "failed" and record.error is not None and record.error.detail == "run cancelled"
    assert record.hub.closed


async def test_run_survives_client_disconnect(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.runner.gate = asyncio.Event()
    started = await asgi_request(
        rig.app, "POST", "/scans", body=json.dumps({"tool": "echo", "target": "example.com", "scope": {}}).encode()
    )
    rid = started.json()["run_id"]
    stream = await asgi_request(rig.app, "GET", f"/runs/{rid}/events", watch=lambda got: b"event: stage" in got)
    assert stream.status == 200 and b"event: run_finished" not in stream.body
    rig.runner.gate.set()
    await settled(rig.manager, rid)
    assert rig.manager.get(rid).state == "succeeded" and rid in rig.db.runs


async def test_run_finished_arrives_only_after_state_settles(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.runner.gate = asyncio.Event()
    started = await asgi_request(
        rig.app, "POST", "/scans", body=json.dumps({"tool": "echo", "target": "example.com", "scope": {}}).encode()
    )
    rid = started.json()["run_id"]
    seen: dict[str, Any] = {}

    def watch(got: bytes) -> bool:
        if b"event: run_finished" in got and not seen:
            record = rig.manager.get(rid)
            seen.update(state=record.state, exit_code=record.exit_code, recorded=rid in rig.db.runs)
        return False

    reader = asyncio.create_task(asgi_request(rig.app, "GET", f"/runs/{rid}/events", watch=watch))
    await asyncio.sleep(0.05)
    rig.runner.gate.set()
    body = (await reader).body.decode()
    assert seen == {"state": "succeeded", "exit_code": 0, "recorded": True}
    assert body.count("event: run_finished") == 1
    final = json.loads(body.split("event: run_finished", 1)[1].split("data:", 1)[1].split("\n", 1)[0])
    assert final["data"] == {"exit_code": 0, "finding_counts": {"DET_ONLY": 2}}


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


def test_relative_workflow_path_is_taken_from_the_root(rig: Rig, tmp_path) -> None:  # type: ignore[no-untyped-def]
    (tmp_path / "flows").mkdir()
    (tmp_path / "flows" / "w.yml").write_text(WORKFLOW)
    assert rig.client.post("/workflows/runs", json={"workflow_path": "flows/w.yml"}).status_code == 202


def test_workflow_path_with_wrong_suffix_404(rig: Rig, tmp_path) -> None:  # type: ignore[no-untyped-def]
    (tmp_path / "w.txt").write_text(WORKFLOW)
    assert rig.client.post("/workflows/runs", json={"workflow_path": "w.txt"}).status_code == 404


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


async def test_raw_chunked_body_over_the_cap_413(tmp_path: Path) -> None:
    rig = Rig(tmp_path, max_body=100)
    chunks = [b'{"tool": "echo", "target": "', b"a" * 60, b"b" * 60, b'", "scope": {}}']
    res = await asgi_request(rig.app, "POST", "/scans", body=chunks)
    assert res.status == 413 and res.json()["code"] == "payload_too_large" and rig.runner.calls == []


async def test_raw_chunked_body_under_the_cap_reassembled(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    chunks = [b'{"tool": "ec', b'ho", "target": "exa', b'mple.com", "scope": {}}']
    res = await asgi_request(rig.app, "POST", "/scans", body=chunks)
    assert res.status == 202
    await settled(rig.manager, res.json()["run_id"])


@pytest.mark.parametrize(
    "extra",
    [
        "scope: /etc/passwd\n",
        "scope: ../outside-scope.yaml\n",
        "state: /tmp/gva-elsewhere.db\n",
        "report:\n  out_dir: ../../reports-elsewhere\n",
    ],
)
def test_workflow_paths_outside_the_root_refused(rig: Rig, extra: str) -> None:
    res = rig.client.post("/workflows/runs", json={"workflow": WORKFLOW + extra})
    assert res.status_code == 400 and res.json()["code"] == "config_error"
    assert "root:" not in res.text and rig.engine.calls == []


def test_workflow_paths_inside_the_root_allowed(rig: Rig) -> None:
    body = WORKFLOW + "state: .gva/state.db\nreport:\n  out_dir: reports\n"
    assert rig.client.post("/workflows/runs", json={"workflow": body}).status_code == 202


class _FileInput(PlainInput):
    """An input model that names a local file, like the pcap, logs and hashes tools."""

    path: Path | None = None


def test_scan_input_file_outside_the_server_folder_refused(rig: Rig, tmp_path: Path) -> None:
    rig.registry.tool.spec.input_model = _FileInput
    for outside in ("/etc/passwd", "../../etc/shadow", str(tmp_path.parent / "elsewhere.pcap")):
        res = rig.client.post("/scans", json={"tool": "echo", "scope": {}, "inputs": {"path": outside}})
        assert res.status_code == 400 and res.json()["code"] == "config_error"
        assert "path" in res.json()["detail"] and outside not in res.text
    assert rig.runner.calls == []


def test_scan_input_file_through_a_symlink_out_of_the_folder_refused(rig: Rig, tmp_path: Path) -> None:
    rig.registry.tool.spec.input_model = _FileInput
    (tmp_path / "link").symlink_to("/etc")
    res = rig.client.post(
        "/scans", json={"tool": "echo", "scope": {}, "inputs": {"path": str(tmp_path / "link" / "hosts")}}
    )
    assert res.status_code == 400 and rig.runner.calls == []


def test_scan_input_file_inside_the_server_folder_accepted(rig: Rig, tmp_path: Path) -> None:
    rig.registry.tool.spec.input_model = _FileInput
    (tmp_path / "capture.pcap").write_bytes(b"")
    res = rig.client.post(
        "/scans", json={"tool": "echo", "scope": {}, "inputs": {"path": str(tmp_path / "capture.pcap")}}
    )
    assert res.status_code == 202


def test_passive_scan_with_a_file_needs_no_scope_or_target(rig: Rig, tmp_path: Path) -> None:
    """A passive tool (logs, pcap, hashes) reads a file; it is not a host to scope-check."""
    from gva.scope import SafetyTier

    rig.registry.tool.spec.input_model = _FileInput
    rig.registry.tool.spec.tier = SafetyTier.PASSIVE
    (tmp_path / "auth.log").write_text("x\n")
    res = rig.client.post("/scans", json={"tool": "echo", "inputs": {"path": str(tmp_path / "auth.log")}})
    assert res.status_code == 202, res.text


def test_passive_scan_still_checks_a_host_target(rig: Rig) -> None:
    """A passive tool given a real host as target (geo) still gets that host scope-checked."""
    from gva.scope import SafetyTier

    rig.registry.tool.spec.tier = SafetyTier.PASSIVE
    res = rig.scan(target=DENIED_TARGET)
    assert res.status_code == 403 and res.json()["code"] == "scope_violation", res.text
