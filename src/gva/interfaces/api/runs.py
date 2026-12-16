"""Starting runs in the background and keeping their status, events and results."""

from __future__ import annotations

import asyncio
import logging
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, SecretStr, ValidationError

from gva.core.findings import Finding, FindingSet, ReconciliationState
from gva.core.run import EventBus, RunEvent
from gva.errors import ConfigError, GVAError, PromptRequired, ScopeViolation, ToolUnavailable
from gva.interfaces.api.auth import ApiError
from gva.interfaces.api.events import EventHub
from gva.interfaces.api.schemas import (
    ErrorBody,
    RunAccepted,
    RunOptions,
    RunState,
    RunStatus,
    ScanRequest,
    WorkflowRunRequest,
)
from gva.scope import Scope, ScopeGuard

if TYPE_CHECKING:
    from gva.core.results import RunResult
    from gva.core.run import Runner
    from gva.core.tool import ToolRegistry
    from gva.settings import Settings
    from gva.store.findings_db import FindingsDB
    from gva.workflow.engine import WorkflowEngine

log = logging.getLogger(__name__)

RUN_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩]")
EXIT_USAGE, EXIT_RUNTIME = 2, 3

GuardFactory = Callable[[Scope, bool], ScopeGuard]


class ErrorMapper:
    """Turns exceptions into the stable ``ErrorBody`` codes and HTTP statuses of the contract."""

    _TABLE: tuple[tuple[type[Exception], int, str], ...] = (
        (ScopeViolation, 403, "scope_violation"),
        (ToolUnavailable, 503, "tool_unavailable"),
        (PromptRequired, 428, "prompt_required"),
        (ConfigError, 400, "config_error"),
    )

    @staticmethod
    def clean(text: str, secrets_: tuple[str, ...] = ()) -> str:
        """Strip control characters and any secret value from text sent to clients."""
        for secret in secrets_:
            if secret:
                text = text.replace(secret, "***")
        return CONTROL_CHARS.sub("", text)[:2000]

    @classmethod
    def classify(cls, exc: BaseException) -> tuple[int, str]:
        for kind, status, code in cls._TABLE:
            if isinstance(exc, kind):
                return status, code
        return 500, "internal_error"

    @classmethod
    def body(cls, exc: BaseException, secrets_: tuple[str, ...] = ()) -> ErrorBody:
        _, code = cls.classify(exc)
        detail = cls.clean(str(exc), secrets_) if isinstance(exc, GVAError) else "internal error"
        return ErrorBody(code=code, detail=detail)


@dataclass
class RunRecord:
    """Everything the API remembers about one run."""

    run_id: str
    kind: str
    name: str
    hub: EventHub
    state: RunState = "queued"
    created: datetime = field(default_factory=lambda: datetime.now(UTC))
    started: datetime | None = None
    finished: datetime | None = None
    findings: list[Finding] = field(default_factory=list)
    hypotheses: list[Finding] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)
    error: ErrorBody | None = None
    exit_code: int | None = None
    task: asyncio.Task[None] | None = None

    @property
    def active(self) -> bool:
        return self.state in ("queued", "running")

    def counts(self) -> dict[ReconciliationState, int]:
        counts: dict[ReconciliationState, int] = {}
        for finding in self.findings:
            counts[finding.state] = counts.get(finding.state, 0) + 1
        return counts

    def status(self) -> RunStatus:
        return RunStatus(
            run_id=self.run_id,
            kind=self.kind,  # type: ignore[arg-type]
            name=self.name,
            state=self.state,
            created=self.created,
            started=self.started,
            finished=self.finished,
            finding_counts=self.counts(),
            hypothesis_count=len(self.hypotheses),
            exit_code=self.exit_code,
            errors=self.errors,
            error=self.error,
        )


class RunManager:
    """Validates a request, answers at once, and runs it on the server's event loop."""

    def __init__(
        self,
        settings: Settings,
        runner: Runner,
        engine: WorkflowEngine,
        db: FindingsDB,
        registry: ToolRegistry,
        *,
        guard_factory: GuardFactory = ScopeGuard,
        bus_factory: Callable[[], EventBus] = EventBus,
        max_concurrent: int = 4,
        max_records: int = 500,
        event_capacity: int = 2000,
        workflow_root: Path | None = None,
    ) -> None:
        self.settings = settings
        self.runner = runner
        self.engine = engine
        self.db = db
        self.registry = registry
        self._guard_factory = guard_factory
        self._bus_factory = bus_factory
        self._max_concurrent = max_concurrent
        self._max_records = max_records
        self._event_capacity = event_capacity
        self._workflow_root = (workflow_root or Path.cwd()).resolve()
        self._records: dict[str, RunRecord] = {}

    # ----- lookups -----

    def find(self, run_id: str) -> RunRecord | None:
        return self._records.get(run_id) if RUN_ID_PATTERN.match(run_id) else None

    def get(self, run_id: str) -> RunRecord:
        record = self.find(run_id)
        if record is None:
            raise ApiError(404, "not_found", "no such run")
        return record

    def list(self, state: str | None, kind: str | None, offset: int, limit: int) -> list[RunStatus]:
        records = sorted(self._records.values(), key=lambda r: r.created, reverse=True)
        picked = [r for r in records if (state is None or r.state == state) and (kind is None or r.kind == kind)]
        return [r.status() for r in picked[offset : offset + limit]]

    # ----- starting runs -----

    def start_scan(self, request: ScanRequest) -> RunAccepted:
        if request.tool not in self.registry.names():
            raise ApiError(404, "not_found", "no such tool")
        tool = self.registry.get(request.tool)
        tool.check_available()
        inputs = dict(request.inputs)
        if request.target is not None:
            inputs[self._primary_field(tool.spec.input_model)] = request.target
        try:
            validated = tool.spec.input_model.model_validate(inputs)
        except ValidationError as exc:
            raise ApiError(422, "validation_error", ErrorMapper.clean(str(exc))) from exc
        scope = request.scope or Scope.single_target(self._single_target(request.target))
        guard = self._guard_factory(scope, request.allow_intrusive)
        guard.check_tier(tool.spec.tier)
        findings_input = self._findings_input(request)
        if self._accepts_mfa(tool.spec.input_model, request.mfa_token):
            validated = validated.model_copy(update={"mfa_token": self._secret(request.mfa_token)})
        record = self._new_record("tool", request.tool)
        coro = self.runner.run_tool(
            request.tool,
            validated,
            guard,
            providers=request.providers,
            llm_mode=request.llm_mode,
            findings_input=findings_input,
            interactive=False,
            events=self._attach(record),
            run_id=record.run_id,
        )
        return self._launch(record, coro, request)

    def start_workflow(self, request: WorkflowRunRequest) -> RunAccepted:
        from gva.workflow.schema import Workflow

        if request.workflow is not None:
            workflow = Workflow.from_yaml(request.workflow)
        else:
            workflow = Workflow.from_file(self._workflow_file(request.workflow_path or ""))
        inputs = dict(request.inputs)
        if request.mfa_token is not None:
            inputs["mfa_token"] = self._secret(request.mfa_token)
        record = self._new_record("workflow", workflow.name)
        coro = self.engine.run(
            workflow,
            inputs=inputs,
            events=self._attach(record),
            interactive=False,
            allow_intrusive=request.allow_intrusive,
            run_id=record.run_id,
        )
        return self._launch(record, coro, request)

    async def shutdown(self) -> None:
        """Cancel runs that are still going when the server stops."""
        tasks = [r.task for r in self._records.values() if r.task is not None and not r.task.done()]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    # ----- internals -----

    @staticmethod
    def _secret(value: SecretStr | None) -> str | None:
        return value.get_secret_value() if value is not None else None

    @staticmethod
    def _primary_field(model: type[BaseModel]) -> str:
        for name, info in model.model_fields.items():
            extra = info.json_schema_extra
            if isinstance(extra, dict) and extra.get("primary"):
                return name
        raise ApiError(422, "validation_error", "this tool has no primary input; use inputs instead of target")

    @staticmethod
    def _accepts_mfa(model: type[BaseModel], token: SecretStr | None) -> bool:
        return token is not None and "mfa_token" in model.model_fields

    @staticmethod
    def _single_target(target: str | None) -> str:
        if target is None:
            raise ApiError(422, "validation_error", "give a scope, or a target for an implicit one-target scope")
        return target

    def _findings_input(self, request: ScanRequest) -> FindingSet | None:
        if request.findings_run_id is None:
            return request.findings
        if not RUN_ID_PATTERN.match(request.findings_run_id):
            raise ApiError(404, "not_found", "no such run")
        loaded = self.db.load(request.findings_run_id)
        if not loaded:
            raise ApiError(404, "not_found", "no recorded findings for that run")
        return FindingSet(findings=loaded)

    def _workflow_file(self, raw: str) -> Path:
        try:
            path = Path(raw).resolve()
        except (OSError, ValueError) as exc:
            raise ApiError(404, "not_found", "workflow file not found") from exc
        if not path.is_relative_to(self._workflow_root) or path.suffix not in (".yml", ".yaml") or not path.is_file():
            raise ApiError(404, "not_found", "workflow file not found")
        return path

    def _new_record(self, kind: str, name: str) -> RunRecord:
        if sum(1 for r in self._records.values() if r.active) >= self._max_concurrent:
            raise ApiError(429, "too_many_runs", "too many runs in progress; try again later")
        record = RunRecord(
            run_id=f"r-{secrets.token_hex(6)}", kind=kind, name=name, hub=EventHub(self._event_capacity)
        )
        self._records[record.run_id] = record
        self._evict()
        return record

    def _evict(self) -> None:
        finished = sorted((r for r in self._records.values() if not r.active), key=lambda r: r.created)
        for old in finished[: max(0, len(self._records) - self._max_records)]:
            del self._records[old.run_id]

    def _attach(self, record: RunRecord) -> EventBus:
        bus = self._bus_factory()
        record.hub.attach(bus)
        return bus

    def _launch(self, record: RunRecord, coro: Any, options: RunOptions) -> RunAccepted:
        secrets_ = (self._secret(options.mfa_token) or "",)
        record.task = asyncio.create_task(self._execute(record, coro, secrets_))
        base = f"/runs/{record.run_id}"
        return RunAccepted(
            run_id=record.run_id,
            status_url=base,
            events_url=f"{base}/events",
            findings_url=f"{base}/findings",
        )

    async def _execute(self, record: RunRecord, coro: Any, secrets_: tuple[str, ...]) -> None:
        record.state, record.started = "running", datetime.now(UTC)
        try:
            result: RunResult = await coro
            await asyncio.to_thread(self.db.record, result)
            record.findings = list(result.ledger.findings)
            record.hypotheses = list(result.ledger.hypotheses)
            record.errors = {k: ErrorMapper.clean(v, secrets_) for k, v in result.errors.items()}
            record.state, record.exit_code = "succeeded", 0
        except asyncio.CancelledError:
            record.state, record.exit_code = "failed", EXIT_RUNTIME
            record.error = ErrorBody(code="internal_error", detail="run cancelled")
            raise
        except Exception as exc:
            record.state = "failed"
            record.error = ErrorMapper.body(exc, secrets_)
            status, _ = ErrorMapper.classify(exc)
            record.exit_code = EXIT_USAGE if status < 500 else EXIT_RUNTIME
            if not isinstance(exc, GVAError):
                log.exception("run %s crashed", record.run_id)
        finally:
            record.finished = datetime.now(UTC)
            self._finish_stream(record)

    def _finish_stream(self, record: RunRecord) -> None:
        """Make sure every stream ends with a ``run_finished`` event, even after a crash."""
        hub = record.hub
        if hub.closed:
            return
        if record.error is not None:
            hub.publish(RunEvent(run_id=record.run_id, kind="error", message=record.error.detail))
        counts = {state.value: n for state, n in record.counts().items()}
        hub.publish(
            RunEvent(
                run_id=record.run_id,
                kind="run_finished",
                data={"exit_code": record.exit_code, "finding_counts": counts},
            )
        )
        hub.close()
