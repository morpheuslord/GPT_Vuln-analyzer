"""The one seam between the TUI and the rest of GVA.

The views only talk to ``TuiBackend``. ``LiveBackend`` runs everything in-process against
``Runner``, ``WorkflowEngine``, ``FindingsDB``, ``ScopeGuard`` and the intel store; tests
use a scripted fake so the screens can be driven without any of those being finished.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import TYPE_CHECKING, Any

from gva.errors import GVAError
from gva.interfaces.tui.models import (
    FieldInfo,
    LaunchRequest,
    ScopeVerdict,
    SnapshotAge,
    ToolInfo,
    WorkflowInfo,
)

if TYPE_CHECKING:
    from gva.core.results import Diff, RunResult
    from gva.core.run import EventBus, Runner
    from gva.settings import Settings


class TuiBackend(ABC):
    """Everything the screens need from GVA, behind plain methods."""

    @abstractmethod
    def tools(self) -> list[ToolInfo]:
        """Every registered tool, with the reason when it cannot run."""

    @abstractmethod
    def workflows(self) -> list[WorkflowInfo]:
        """Workflow files the launcher can offer."""

    @abstractmethod
    async def start(self, request: LaunchRequest, events: EventBus, run_id: str) -> RunResult:
        """Run a tool or workflow, publishing progress on ``events``, and return its result."""

    @abstractmethod
    def diff(self, result: RunResult) -> Diff:
        """Compare a finished run with the previous run of the same name."""

    @abstractmethod
    def scope_check(self, target: str, scope_path: Path | None) -> ScopeVerdict:
        """Say whether a target is in scope."""

    @abstractmethod
    def intel_status(self) -> list[SnapshotAge]:
        """Ages of the local intel snapshots."""


class LiveBackend(TuiBackend):
    """The real backend. Anything unfinished upstream surfaces as an error the UI shows inline."""

    STALE_DAYS = 7.0

    def __init__(
        self,
        settings: Settings,
        runner: Runner | None = None,
        workflow_dirs: list[Path] | None = None,
        state_path: Path | None = None,
    ) -> None:
        self._settings = settings
        self._runner = runner
        self._workflow_dirs = workflow_dirs if workflow_dirs is not None else [Path("integrations/workflows")]
        self._state_path = state_path or settings.state_path
        self._previous: dict[str, str | None] = {}

    def _get_runner(self) -> Runner:
        if self._runner is None:
            from gva.interfaces.cli.app import build_runner

            self._runner = build_runner(self._settings)
        return self._runner

    def tools(self) -> list[ToolInfo]:
        from gva.core.tool import registry

        statuses = registry.status()
        infos: list[ToolInfo] = []
        for name in sorted(registry.names()):
            status = statuses.get(name, "ok")
            try:
                spec = registry.get(name).spec
            except GVAError as exc:
                infos.append(ToolInfo(name=name, status=str(exc) or status))
                continue
            fields = [
                FieldInfo(
                    name=key,
                    required=field.is_required(),
                    primary=bool((field.json_schema_extra or {}).get("primary")) if isinstance(field.json_schema_extra, dict) else False,
                    description=field.description or "",
                )
                for key, field in spec.input_model.model_fields.items()
            ]
            infos.append(ToolInfo(name=name, summary=spec.summary, tier=str(spec.tier), status=status, fields=fields))
        return infos

    def workflows(self) -> list[WorkflowInfo]:
        found: list[WorkflowInfo] = []
        for directory in self._workflow_dirs:
            if not directory.is_dir():
                continue
            for path in sorted([*directory.glob("*.yaml"), *directory.glob("*.yml")]):
                found.append(WorkflowInfo(name=path.stem, path=path))
        return found

    async def start(self, request: LaunchRequest, events: EventBus, run_id: str) -> RunResult:
        result = await self._dispatch(request, events, run_id)
        from gva.store.findings_db import FindingsDB

        db = FindingsDB(self._state_path)
        self._previous[result.run_id] = db.last_run_id(result.name, before=result.run_id)
        db.record(result)
        return result

    async def _dispatch(self, request: LaunchRequest, events: EventBus, run_id: str) -> RunResult:
        from gva.scope import Scope, ScopeGuard
        from gva.settings import LLMMode

        llm_mode = LLMMode(request.llm_mode) if request.llm_mode else None
        providers = request.providers or None
        if request.kind == "workflow":
            from gva.workflow.engine import WorkflowEngine

            if request.workflow_path is None:
                raise GVAError("No workflow file was chosen.")
            engine = WorkflowEngine(self._settings, self._get_runner())
            return await engine.run(
                request.workflow_path,
                inputs=dict(request.inputs),
                events=events,
                allow_intrusive=request.allow_intrusive,
                run_id=run_id,
            )
        if request.scope_path is not None:
            scope = Scope.from_file(request.scope_path)
        else:
            target = self._primary_value(request)
            scope = Scope.single_target(target) if target else Scope.passive_only()
        guard = ScopeGuard(scope, allow_intrusive_flag=request.allow_intrusive)
        return await self._get_runner().run_tool(
            request.name,
            dict(request.inputs),
            guard,
            providers=providers,
            llm_mode=llm_mode,
            interactive=False,
            events=events,
            run_id=run_id,
        )

    def _primary_value(self, request: LaunchRequest) -> str | None:
        for info in self.tools():
            if info.name == request.name:
                for field in info.fields:
                    if field.primary and field.name in request.inputs:
                        return request.inputs[field.name]
        return None

    def diff(self, result: RunResult) -> Diff:
        from gva.store.findings_db import FindingsDB

        return FindingsDB(self._state_path).diff(result, self._previous.get(result.run_id))

    def scope_check(self, target: str, scope_path: Path | None) -> ScopeVerdict:
        from gva.errors import ScopeViolation
        from gva.scope import Scope, ScopeGuard

        scope: Any = Scope.from_file(scope_path) if scope_path else Scope.passive_only()
        try:
            ScopeGuard(scope).check_target(target)
        except ScopeViolation as exc:
            return ScopeVerdict(target=target, allowed=False, detail=str(exc))
        return ScopeVerdict(target=target, allowed=True, detail="Allowed by the scope.")

    def intel_status(self) -> list[SnapshotAge]:
        from gva.intel.lookup import LocalIntel

        age = LocalIntel.open(self._settings.data_dir / "intel.db").snapshot_age_days()
        return [SnapshotAge(name="Oldest snapshot", age_days=age, stale=age is not None and age > self.STALE_DAYS)]
