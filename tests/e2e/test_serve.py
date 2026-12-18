"""``gva serve``: start the REST API on loopback, POST runs, stream their events, read results."""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from tests.e2e import datagen
from tests.e2e.conftest import Gva, require_module
from tests.e2e.targets import LOOPBACK, WebTarget, free_port


@pytest.fixture
def api(gva: Gva) -> Iterator[httpx.Client]:
    require_module("fastapi")
    require_module("uvicorn")
    port = free_port()
    proc = gva.popen("serve", "--host", LOOPBACK, "--port", str(port))
    client = httpx.Client(base_url=f"http://{LOOPBACK}:{port}", trust_env=False, timeout=30)
    try:
        deadline = time.monotonic() + 30
        while True:
            if proc.poll() is not None:
                pytest.fail(f"gva serve exited {proc.returncode}: {proc.stderr.read() if proc.stderr else ''}")
            try:
                if client.get("/health").status_code == 200:
                    break
            except httpx.TransportError:
                pass
            if time.monotonic() > deadline:
                pytest.fail("gva serve did not answer /health within 30 s")
            time.sleep(0.2)
        yield client
    finally:
        client.close()
        proc.terminate()
        try:
            _, stderr = proc.communicate(timeout=10)
        except Exception:
            proc.kill()
            _, stderr = proc.communicate()
        assert "Traceback (most recent call last)" not in (stderr or ""), stderr


def stream_events(client: httpx.Client, run_id: str, timeout: float = 60) -> list[dict[str, Any]]:
    """Read the run's SSE stream until its own run_finished event (no step ID)."""
    events: list[dict[str, Any]] = []
    deadline = time.monotonic() + timeout
    with client.stream("GET", f"/runs/{run_id}/events", headers={"Accept": "text/event-stream"}) as response:
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        for line in response.iter_lines():
            if time.monotonic() > deadline:
                pytest.fail(f"no run_finished within {timeout} s; got {[e.get('kind') for e in events]}")
            if not line.startswith("data:"):
                continue
            payload = line.removeprefix("data:").strip()
            if not payload:
                continue
            event = json.loads(payload)
            events.append(event)
            if event.get("kind") == "run_finished" and not event.get("step_id"):
                break
    return events


def wait_finished(client: httpx.Client, run_id: str) -> dict[str, Any]:
    for _ in range(100):
        status = client.get(f"/runs/{run_id}").json()
        if status["state"] in ("finished", "failed", "cancelled", "succeeded", "done", "error"):
            return status
        time.sleep(0.1)
    pytest.fail(f"run {run_id} did not settle: {status}")


def test_api_scan_events_and_findings(api: httpx.Client, web: WebTarget) -> None:
    assert api.get("/health").json()
    tools = {tool["name"] for tool in api.get("/tools").json()}
    assert {"http", "nmap", "logs", "ingest"} <= tools
    accepted = api.post("/scans", json={"tool": "http", "target": web.url, "llm_mode": "off"})
    assert accepted.status_code == 202, accepted.text
    body = accepted.json()
    run_id = body["run_id"]
    assert body["events_url"].endswith(f"/runs/{run_id}/events")
    events = stream_events(api, run_id)
    kinds = [event["kind"] for event in events]
    assert kinds[0] == "run_started" or "run_started" in kinds
    assert "progress" in kinds or "stage" in kinds
    assert kinds[-1] == "run_finished"
    status = wait_finished(api, run_id)
    assert status["exit_code"] == 0 and status["name"] == "http"
    page = api.get(f"/runs/{run_id}/findings").json()
    assert page["items"] if "items" in page else page["findings"]
    assert api.get("/runs").status_code == 200
    assert api.get("/findings", params={"name": "http"}).status_code == 200


def test_api_passive_tool_with_a_file_input(api: httpx.Client, gva: Gva) -> None:
    """A passive tool's file input needs no scope and no target (logs reads a local file)."""
    log_file = datagen.syslog_auth(gva.root / "auth.log")
    accepted = api.post("/scans", json={"tool": "logs", "inputs": {"path": str(log_file)}, "llm_mode": "off"})
    assert accepted.status_code == 202, accepted.text
    run_id = accepted.json()["run_id"]
    stream_events(api, run_id)
    assert wait_finished(api, run_id)["exit_code"] == 0


def test_api_refuses_bad_requests_cleanly(api: httpx.Client, tmp_path: Path) -> None:
    assert api.post("/scans", json={"tool": "nope"}).status_code == 404
    refused = api.post("/scans", json={"tool": "http", "target": "https://192.0.2.10/", "llm_mode": "off", "scope": {}})
    assert refused.status_code in (400, 403, 422), refused.text
    assert "detail" in refused.json() or "error" in refused.json() or "code" in refused.json()
    assert api.get("/runs/does-not-exist").status_code == 404
