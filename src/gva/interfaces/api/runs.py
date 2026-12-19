"""Starting runs in the background and keeping their status, events and results."""

from __future__ import annotations

import asyncio
import logging
import re
import secrets
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ValidationError

from gva.core.findings import Finding, FindingSet, ReconciliationState
from gva.core.run import RUN_FAILURES, EventBus, RunEvent
from gva.core.tool import FileRoot
from gva.errors import ConfigError, GVAError, PromptRequired, ScopeViolation, ToolUnavailable
from gva.interfaces.api.auth import ApiError
from gva.interfaces.api.events import EventHub
from gva.interfaces.api.schemas import (
    ErrorBody,
    ReportCoverage,
    RunAccepted,
    RunOptions,
    RunState,
    RunStatus,
    ScanRequest,
    WorkflowRunRequest,
)
from gva.scope import SafetyTier, Scope, ScopeGuard, Target
from gva.workflow.schema import Workflow

if TYPE_CHECKING:
    from gva.core.results import RunResult
    from gva.core.run import Runner
    from gva.core.tool import ToolRegistry
    from gva.settings import Settings
    from gva.store.findings_db import FindingsDB
    from gva.workflow.engine import WorkflowEngine

log = logging.getLogger(__name__)

RUN_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
# C0/C1 controls (newline and tab are kept), zero-width characters, and bidi embeddings,
# overrides and isolates, which can make text read differently from what it says.
CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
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
    def validation_detail(cls, errors: Iterable[Mapping[str, Any]], secrets_: tuple[str, ...] = ()) -> str:
        """Describe validation errors by field path and message only.

        Pydantic's own text repeats the offending input, which may be a secret or something a
        hostile client wants reflected back, so only ``loc`` and ``msg`` are used.
        """
        parts = [f"{'.'.join(str(p) for p in error.get('loc', ()))}: {error.get('msg', 'invalid')}" for error in errors]
        return cls.clean("; ".join(parts) or "invalid input", secrets_)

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


def report_coverage(result: RunResult, samples: int, secrets_: tuple[str, ...] = ()) -> list[ReportCoverage]:
    """What each tool analysed, cleaned for clients and with any run secret blanked out."""
    from gva.report import coverage as cov

    shown: list[ReportCoverage] = []
    for view in cov.views(result):
        data = cov.cleaned(view.coverage, samples)
        if secrets_:
            data = data.model_copy(
                update={
                    "summary": ErrorMapper.clean(data.summary, secrets_),
                    "items": [
                        item.model_copy(update={"value": ErrorMapper.clean(item.value, secrets_)})
                        for item in data.items
                    ],
                    "sample": [ErrorMapper.clean(line, secrets_) for line in data.sample],
                }
            )
        shown.append(
            ReportCoverage(
                tool=ErrorMapper.clean(view.tool, secrets_),
                subject=ErrorMapper.clean(view.subject, secrets_),
                finding_count=view.finding_count,
                fallback=view.fallback,
                coverage=data,
            )
        )
    return shown


@dataclass
class RunRecord:
    """Everything the API remembers about one run."""

    run_id: str
    kind: Literal["tool", "workflow"]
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
    coverage: list[ReportCoverage] = field(default_factory=list)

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
            kind=self.kind,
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
            coverage=self.coverage,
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
        # Tool inputs sent over the API may only name files inside the same folder, so a
        # caller cannot make the server read, write or run any other file it can reach.
        self._file_root = FileRoot(self._workflow_root)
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

    async def start_scan(self, request: ScanRequest) -> RunAccepted:
        """Check the request, then start the tool in the background. Raises before anything runs."""
        if request.tool not in self.registry.names():
            raise ApiError(404, "not_found", "no such tool")
        tool = self.registry.get(request.tool)
        tool.check_available()
        model = tool.spec.input_model
        inputs = self._without_inline_secret(request.inputs)
        if request.target is not None:
            primary = self._primary_field(model)
            if primary in inputs:
                raise ApiError(422, "validation_error", f"target and inputs.{primary} both set {primary!r}")
            inputs[primary] = request.target
        if request.mfa_token is not None:
            if "mfa_token" not in model.model_fields:
                raise ApiError(422, "validation_error", "this tool takes no mfa_token")
            # Handed over as the SecretStr itself, so the tool's input model keeps it masked.
            inputs["mfa_token"] = request.mfa_token
        secrets_ = self._secrets(request)
        try:
            validated = model.model_validate(inputs)
        except ValidationError as exc:
            raise ApiError(422, "validation_error", ErrorMapper.validation_detail(exc.errors(), secrets_)) from None
        try:
            self._file_root.check(request.tool, validated)
        except ConfigError as exc:
            raise ApiError(400, "config_error", str(exc)) from None
        # A passive tool's file or token input is not a host: it needs no scope and is not checked as one.
        target = request.target
        passive = tool.spec.tier is SafetyTier.PASSIVE
        if passive and (target is None or not Target.is_network_target(target)):
            target = None
        if request.scope is not None:
            scope = request.scope
        elif passive and target is None:
            scope = Scope.passive_only()
        else:
            scope = Scope.single_target(self._single_target(target))
        guard = self._guard_factory(scope, request.allow_intrusive)
        guard.check_tier(tool.spec.tier)
        if target is not None:
            guard.check_target(target)
        if (request.findings is not None or request.findings_run_id is not None) and not tool.spec.consumes_findings:
            raise ApiError(422, "validation_error", f"tool {request.tool!r} does not take findings")
        findings_input = await self._findings_input(request)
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
        return self._launch(record, coro, secrets_)

    def start_workflow(self, request: WorkflowRunRequest) -> RunAccepted:
        """Parse the workflow, then start it in the background. Scope is checked by the engine."""
        if request.workflow is not None:
            workflow = Workflow.from_yaml(request.workflow, base_dir=self._workflow_root)
        else:
            workflow = Workflow.from_file(self._workflow_file(request.workflow_path or ""))
        self._confine(workflow)
        inputs = self._without_inline_secret(request.inputs)
        if request.mfa_token is not None:
            # The engine takes workflow secrets as SecretStr under SECRET_INPUTS, hands them only
            # to tools that declare the field, and redacts them from everything it emits.
            inputs["mfa_token"] = request.mfa_token
        record = self._new_record("workflow", workflow.name)
        coro = self.engine.run(
            workflow,
            inputs=inputs,
            events=self._attach(record),
            interactive=False,
            allow_intrusive=request.allow_intrusive,
            run_id=record.run_id,
        )
        return self._launch(record, coro, self._secrets(request))

    async def shutdown(self) -> None:
        """Cancel runs that are still going when the server stops, and end their streams."""
        tasks = [r.task for r in self._records.values() if r.task is not None and not r.task.done()]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        # A task cancelled before its first step never ran its own clean-up.
        for record in self._records.values():
            if record.active:
                self._mark_cancelled(record)
                record.finished = datetime.now(UTC)
                self._finish_stream(record)

    # ----- internals -----

    @staticmethod
    def _secrets(request: RunOptions) -> tuple[str, ...]:
        """Secret values to scrub from anything this run shows a client."""
        return (request.mfa_token.get_secret_value(),) if request.mfa_token is not None else ()

    @staticmethod
    def _without_inline_secret(inputs: dict[str, Any]) -> dict[str, Any]:
        """A copy of the inputs. ``mfa_token`` must come in the masked top-level field, not here."""
        if "mfa_token" in inputs:
            raise ApiError(422, "validation_error", "send mfa_token as the top-level field, not inside inputs")
        return dict(inputs)

    @staticmethod
    def _primary_field(model: type[BaseModel]) -> str:
        for name, info in model.model_fields.items():
            extra = info.json_schema_extra
            if isinstance(extra, dict) and extra.get("primary"):
                return name
        raise ApiError(422, "validation_error", "this tool has no primary input; use inputs instead of target")

    @staticmethod
    def _single_target(target: str | None) -> str:
        if target is None:
            raise ApiError(422, "validation_error", "give a scope, or a target for an implicit one-target scope")
        return target

    async def _findings_input(self, request: ScanRequest) -> FindingSet | None:
        if request.findings_run_id is None:
            return request.findings
        if not RUN_ID_PATTERN.match(request.findings_run_id):
            raise ApiError(404, "not_found", "no such run")
        if await asyncio.to_thread(self.db.run_name, request.findings_run_id) is None:
            raise ApiError(404, "not_found", "no recorded run with that id")
        loaded = await asyncio.to_thread(self.db.load, request.findings_run_id)
        return FindingSet(findings=loaded)

    def _workflow_file(self, raw: str) -> Path:
        """A ``.yml``/``.yaml`` file inside the workflow root, after following symlinks.

        Relative paths are taken from the workflow root. Anything else, including paths the OS
        refuses (null bytes, names too long), is reported as missing.
        """
        try:
            path = (self._workflow_root / raw).resolve()
            usable = path.is_relative_to(self._workflow_root) and path.suffix in (".yml", ".yaml") and path.is_file()
        except (OSError, ValueError):
            usable = False
        if not usable:
            raise ApiError(404, "not_found", "workflow file not found")
        return path

    def _confine(self, workflow: Workflow) -> None:
        """Keep every file a workflow names inside the workflow root.

        A workflow sent over the API could otherwise make the server read any file as its scope
        (and echo parse errors quoting it), or write its findings database and reports anywhere
        the server may write.
        """
        named = {
            "scope": workflow.scope if isinstance(workflow.scope, Path) else None,
            "state": workflow.state,
            "report.out_dir": workflow.report.out_dir,
        }
        for label, path in named.items():
            if path is None:
                continue
            try:
                inside = (self._workflow_root / path).resolve().is_relative_to(self._workflow_root)
            except (OSError, ValueError):
                inside = False
            if not inside:
                raise ApiError(
                    400, "config_error", f"workflow {label} must stay inside the server's workflow directory"
                )

    def _new_record(self, kind: Literal["tool", "workflow"], name: str) -> RunRecord:
        if sum(1 for r in self._records.values() if r.active) >= self._max_concurrent:
            raise ApiError(429, "too_many_runs", "too many runs in progress; try again later")
        record = RunRecord(run_id=f"r-{secrets.token_hex(6)}", kind=kind, name=name, hub=EventHub(self._event_capacity))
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

    def _launch(self, record: RunRecord, coro: Any, secrets_: tuple[str, ...]) -> RunAccepted:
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
            samples = int(getattr(getattr(self.settings, "coverage", None), "sample_lines", 3))
            record.coverage = report_coverage(result, samples, secrets_)
            record.state, record.exit_code = "succeeded", 0
        except asyncio.CancelledError:
            self._mark_cancelled(record)
            raise
        except RUN_FAILURES as exc:
            record.state = "failed"
            record.error = ErrorMapper.body(exc, secrets_)
            status, _ = ErrorMapper.classify(exc)
            record.exit_code = EXIT_USAGE if status < 500 else EXIT_RUNTIME
            if not isinstance(exc, GVAError):
                self._log_crash(record.run_id, exc, secrets_)
        finally:
            record.finished = datetime.now(UTC)
            self._finish_stream(record)

    @staticmethod
    def _mark_cancelled(record: RunRecord) -> None:
        record.state, record.exit_code = "failed", EXIT_RUNTIME
        record.error = ErrorBody(code="internal_error", detail="run cancelled")

    @staticmethod
    def _log_crash(run_id: str, exc: Exception, secrets_: tuple[str, ...]) -> None:
        """Log an unexpected failure. The traceback repeats the message, so it is left out
        whenever the run carried a secret that the message might contain."""
        message = ErrorMapper.clean(str(exc), secrets_)
        log.error("run %s crashed: %s: %s", run_id, type(exc).__name__, message, exc_info=exc if not secrets_ else None)

    def _finish_stream(self, record: RunRecord) -> None:
        """End the stream with the API's own ``run_finished``, now that the state is final.

        The runner's ``run_finished`` was held back by the hub; this one carries the settled
        exit code and finding counts, and is published even after a crash or a cancel.
        """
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
