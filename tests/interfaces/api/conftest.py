"""Fakes and fixtures for the API tests. No real runner, engine, database or model is used."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, ClassVar

import pytest
from fastapi.testclient import TestClient
from pydantic import BaseModel, Field, SecretStr

from gva.core.evidence import DeterministicReport, Severity
from gva.core.findings import (
    Confidence,
    Finding,
    Ledger,
    Origin,
    ReconciliationState,
    VerificationStatus,
)
from gva.core.results import Diff, RunResult
from gva.core.run import EventBus, RunEvent
from gva.errors import ScopeViolation, ToolUnavailable
from gva.interfaces.api.app import create_app
from gva.interfaces.api.runs import RunManager
from gva.scope import SafetyTier, Scope
from gva.settings import Settings

TOKEN = "s3cret-token-value"
BASE_URL = "http://127.0.0.1"
DENIED_TARGET = "denied.example"


def make_finding(
    fp: str, severity: Severity = Severity.HIGH, state: ReconciliationState = ReconciliationState.DET_ONLY
) -> Finding:
    return Finding(
        fingerprint=fp,
        tool="echo",
        subject="example.com",
        title=f"finding {fp}",
        severity=severity,
        state=state,
        origin=Origin.DETERMINISTIC,
        rule_id="R1",
        fact_refs=[],
        evidence_refs=[],
        det_finding=None,
        llm_views=[],
        verification=VerificationStatus.NOT_CHECKED,
        confidence=Confidence(rule=1.0, llm_verbalized=None, provider_agreement=None, self_consistency=None),
        needs_review=False,
        summary="",
        cwe=None,
        cves=[],
    )


class EchoInput(BaseModel):
    target: str = Field(json_schema_extra={"primary": True})
    mfa_token: SecretStr | None = None


class PlainInput(BaseModel):
    """An input model with no primary field and no mfa_token."""

    name: str = "x"


class FakeSpec:
    name = "echo"
    summary = "echo tool"
    tier = SafetyTier.SAFE_ACTIVE
    input_model = EchoInput
    extra = None
    llm_enabled = True
    consumes_findings = False


class FakeTool:
    def __init__(self) -> None:
        self.spec = FakeSpec()
        self.available = True
        self.raise_on_check: Exception | None = None

    def check_available(self) -> None:
        if self.raise_on_check is not None:
            raise self.raise_on_check
        if not self.available:
            raise ToolUnavailable("echo is broken", install_hint="pip install x")


class FakeRegistry:
    def __init__(self) -> None:
        self.tool = FakeTool()

    def names(self) -> list[str]:
        return ["echo"]

    def get(self, name: str) -> FakeTool:
        return self.tool

    def status(self) -> dict[str, str]:
        return {"echo": "ok"}


class FakeGuard:
    """Refuses intrusive tiers without the flag and one fixed target; allows everything else."""

    def __init__(self, scope: Scope, allow_intrusive: bool = False) -> None:
        self.allow_intrusive = allow_intrusive

    def check_tier(self, tier: SafetyTier) -> None:
        if tier is SafetyTier.INTRUSIVE and not self.allow_intrusive:
            raise ScopeViolation("intrusive tier needs --allow-intrusive")

    def check_target(self, target: str) -> None:
        if target == DENIED_TARGET:
            raise ScopeViolation(f"{target} is denied by scope")


class FakeRunner:
    """Publishes scripted events, optionally waits or fails, and returns a result."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.findings: list[Finding] = [make_finding("a"), make_finding("b", Severity.LOW)]
        self.fail: Exception | None = None
        self.gate: asyncio.Event | None = None
        self.emit_finished = True
        self.reports: list[DeterministicReport] = []

    async def run_tool(
        self, name: str, inputs: Any, guard: Any, *, events: EventBus, run_id: str, **kw: Any
    ) -> RunResult:
        self.calls.append({"name": name, "inputs": inputs, "run_id": run_id, **kw})
        # The API must hand secrets over masked, never as a plain str.
        token = getattr(inputs, "mfa_token", None)
        assert token is None or isinstance(token, SecretStr), f"mfa_token arrived as {type(token).__name__}"
        await events.publish(RunEvent(run_id=run_id, kind="run_started"))
        await events.publish(RunEvent(run_id=run_id, kind="stage", message="line1\nline2", data={"stage": "B"}))
        if self.gate is not None:
            await self.gate.wait()
        if self.fail is not None:
            raise self.fail
        if self.emit_finished:
            await events.publish(RunEvent(run_id=run_id, kind="run_finished", data={"exit_code": 0}))
        return self.result(run_id, name)

    def result(self, run_id: str, name: str, kind: str = "tool") -> RunResult:
        now = datetime.now(UTC)
        ledger = Ledger(
            run_id=run_id,
            findings=self.findings,
            hypotheses=[make_finding("h", state=ReconciliationState.LLM_ONLY_UNVERIFIED)],
            errors={},
        )
        return RunResult(
            run_id=run_id,
            kind=kind,
            name=name,
            started=now,
            finished=now,
            ledger=ledger,
            reports=self.reports,
            errors={},
        )  # type: ignore[arg-type]


class FakeEngine:
    def __init__(self, runner: FakeRunner) -> None:
        self.runner = runner
        self.calls: list[dict[str, Any]] = []

    async def run(self, workflow: Any, *, events: EventBus, run_id: str, **kw: Any) -> RunResult:
        self.calls.append({"workflow": workflow, **kw})
        await events.publish(RunEvent(run_id=run_id, kind="run_started"))
        return self.runner.result(run_id, workflow.name, "workflow")


class FakeDB:
    def __init__(self) -> None:
        self.runs: dict[str, tuple[str, list[Finding]]] = {}
        self.order: list[str] = []

    def record(self, result: RunResult) -> None:
        self.runs[result.run_id] = (result.name, list(result.ledger.findings))
        self.order.append(result.run_id)

    def load(self, run_id: str) -> list[Finding]:
        return list(self.runs.get(run_id, ("", []))[1])

    def run_name(self, run_id: str) -> str | None:
        return self.runs[run_id][0] if run_id in self.runs else None

    def last_run_id(self, name: str, before: str | None = None) -> str | None:
        ids = [r for r in self.order if self.runs[r][0] == name]
        if before is not None and before in ids:
            ids = ids[: ids.index(before)]
        return ids[-1] if ids else None

    def diff(self, result: RunResult, previous: str | None) -> Diff:
        old = {f.fingerprint: f for f in self.load(previous)} if previous else {}
        cur = {f.fingerprint: f for f in result.ledger.findings}
        return Diff(
            new=[f for k, f in cur.items() if k not in old],
            unchanged=[f for k, f in cur.items() if k in old],
            resolved=[f for k, f in old.items() if k not in cur],
        )


class Rig:
    """Everything a test needs: the client plus the fakes behind it."""

    token_header: ClassVar[dict[str, str]] = {"Authorization": f"Bearer {TOKEN}"}

    def __init__(self, tmp_path: Any, token: str | None = None, **options: Any) -> None:
        self.runner = FakeRunner()
        self.engine = FakeEngine(self.runner)
        self.db = FakeDB()
        self.registry = FakeRegistry()
        self.settings = Settings(api_token=SecretStr(token) if token else None)
        host = options.pop("host", "127.0.0.1")
        self.app = create_app(
            self.settings,
            self.runner,
            self.engine,
            self.db,
            self.registry,  # type: ignore[arg-type]
            host=host,
            guard_factory=FakeGuard,  # type: ignore[arg-type]
            workflow_root=tmp_path,
            static_dir=tmp_path / "no-static",
            **options,
        )
        self.manager: RunManager = self.app.state.manager
        self.client = TestClient(self.app, base_url=BASE_URL, raise_server_exceptions=False)
        self.headers = self.token_header if token else {}

    def scan(self, **body: Any) -> Any:
        payload = {"tool": "echo", "target": "example.com", "scope": {}, **body}
        return self.client.post("/scans", json=payload, headers=self.headers)

    def finish(self, run_id: str) -> dict[str, Any]:
        """Poll until the run leaves queued/running (the client keeps its event loop alive)."""
        for _ in range(500):
            data = self.client.get(f"/runs/{run_id}", headers=self.headers).json()
            if data["state"] in ("succeeded", "failed"):
                return data  # type: ignore[no-any-return]
            time.sleep(0.01)
        raise AssertionError("run did not finish")


@dataclass
class RawResponse:
    status: int
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body)


async def asgi_request(
    app: Any,
    method: str,
    path: str,
    *,
    body: bytes | list[bytes] = b"",
    headers: dict[str, str] | None = None,
    watch: Callable[[bytes], bool] | None = None,
    timeout: float = 5.0,
) -> RawResponse:
    """Drive the app over raw ASGI on the test's own event loop.

    Unlike the TestClient this sends the path exactly as given (no ``..`` clean-up), sends a
    list ``body`` as separate chunks with no length (like chunked transfer encoding), streams
    the response as it is produced, and can hang up: ``watch`` sees the body received so far
    after every chunk, and returning True makes the client disconnect.
    """
    pieces = list(body) if isinstance(body, list) else [body]
    sent: list[bytes] = [h.lower().encode() for h in (headers or {})]
    raw_headers = [(b"host", b"127.0.0.1")] if b"host" not in sent else []
    raw_headers += [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    if any(pieces) and b"content-type" not in sent:
        raw_headers.append((b"content-type", b"application/json"))
    path_part, _, query = path.partition("?")
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path_part,
        "raw_path": path_part.encode("utf-8", "surrogateescape"),
        "root_path": "",
        "query_string": query.encode(),
        "headers": raw_headers,
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 8000),
    }
    hung_up = asyncio.Event()
    status, response_headers, received = 0, {}, bytearray()

    async def receive() -> dict[str, Any]:
        if pieces:
            piece = pieces.pop(0)
            return {"type": "http.request", "body": piece, "more_body": bool(pieces)}
        await hung_up.wait()
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status
        if message["type"] == "http.response.start":
            status = message["status"]
            response_headers.update({k.decode().lower(): v.decode() for k, v in message.get("headers", [])})
        elif message["type"] == "http.response.body":
            received.extend(message.get("body", b""))
            if watch is not None and watch(bytes(received)):
                hung_up.set()

    await asyncio.wait_for(app(scope, receive, send), timeout)
    return RawResponse(status, response_headers, bytes(received))


async def settled(manager: RunManager, run_id: str, timeout: float = 5.0) -> None:
    """Wait until a run is no longer queued or running."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while manager.get(run_id).active:
        if loop.time() > deadline:
            raise AssertionError("run did not finish")
        await asyncio.sleep(0.01)


@pytest.fixture
def rig_factory(tmp_path: Any) -> Iterator[Callable[..., Rig]]:
    rigs: list[Rig] = []

    def make(token: str | None = None, **options: Any) -> Rig:
        rig = Rig(tmp_path, token, **options)
        rig.client.__enter__()
        rigs.append(rig)
        return rig

    yield make
    for rig in rigs:
        rig.client.__exit__(None, None, None)


@pytest.fixture
def rig(rig_factory: Callable[..., Rig]) -> Rig:
    return rig_factory()
