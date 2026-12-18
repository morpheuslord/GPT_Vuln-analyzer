"""The one seam between the TUI and the rest of GVA.

The views only talk to ``TuiBackend``. ``LiveBackend`` runs everything in-process against
``Runner``, ``WorkflowEngine``, ``FindingsDB``, ``ScopeGuard`` and the intel store; tests
use a scripted fake so the screens can be driven without any of those being finished.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import TYPE_CHECKING, Any, get_args

from pydantic import BaseModel, SecretBytes, SecretStr

from gva.errors import ConfigError, GVAError
from gva.interfaces.tui.models import (
    MFA_FIELD,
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
        """Run a tool or workflow, publishing progress on ``events``, and return its result.

        ``request.mfa_token`` reaches the run as its ``mfa_token`` input and nowhere else.
        A run that needs input nobody gave raises ``PromptRequired``.
        """

    @abstractmethod
    def diff(self, result: RunResult) -> Diff:
        """Compare a finished run with the previous run of the same name."""

    @abstractmethod
    def scope_check(self, target: str, scope_path: Path | None) -> ScopeVerdict:
        """Say whether a target is in scope."""

    @abstractmethod
    def intel_status(self) -> list[SnapshotAge]:
        """Ages of the local intel snapshots."""

    def coverage_display(self) -> tuple[bool, int]:
        """Whether a finished run shows "What was analysed", and how many sample lines.

        Defaults match ``[settings.coverage]``; ``LiveBackend`` reads the real settings.
        """
        return True, 3


class LiveBackend(TuiBackend):
    """The real backend. Anything unfinished upstream surfaces as an error the UI shows inline.

    Tool runs get the same checks as ``gva scan`` before anything touches a target: the scope
    file (or an implicit one-target scope) goes into a ``ScopeGuard`` and the primary target is
    checked against it up front. The runner then checks the safety tier, and the tool checks
    every address it resolves. Workflows take their scope from the workflow file.
    """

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

    def coverage_display(self) -> tuple[bool, int]:
        conf = self._settings.coverage
        return conf.show, conf.sample_lines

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
            fields: list[FieldInfo] = []
            for key, field in spec.input_model.model_fields.items():
                extra = field.json_schema_extra
                fields.append(
                    FieldInfo(
                        name=key,
                        required=field.is_required(),
                        primary=isinstance(extra, dict) and bool(extra.get("primary")),
                        description=field.description or "",
                        secret=key == MFA_FIELD or self._is_secret(field.annotation),
                    )
                )
            infos.append(ToolInfo(name=name, summary=spec.summary, tier=str(spec.tier), status=status, fields=fields))
        return infos

    @classmethod
    def _is_secret(cls, annotation: Any) -> bool:
        """True for ``SecretStr`` and ``SecretBytes`` fields, also inside ``X | None`` and the like."""
        if annotation in (SecretStr, SecretBytes):
            return True
        return any(cls._is_secret(arg) for arg in get_args(annotation))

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
        latest = db.last_run_id(result.name)
        if request.kind == "tool":
            # Same order as ``gva scan``: find the previous run, then store this one.
            self._previous[result.run_id] = latest
            db.record(result)
        else:
            # The workflow engine stores its own runs, and deliberately skips one that failed
            # so a half-finished run never marks findings as resolved. Do not store it again.
            recorded = latest == result.run_id
            self._previous[result.run_id] = db.last_run_id(result.name, before=result.run_id) if recorded else latest
        return result

    async def _dispatch(self, request: LaunchRequest, events: EventBus, run_id: str) -> RunResult:
        if request.kind == "workflow":
            return await self._run_workflow(request, events, run_id)
        return await self._run_tool(request, events, run_id)

    async def _run_workflow(self, request: LaunchRequest, events: EventBus, run_id: str) -> RunResult:
        if request.workflow_path is None:
            raise ConfigError("No workflow file was chosen.")
        from gva.workflow.engine import WorkflowEngine

        inputs: dict[str, Any] = dict(request.inputs)
        if request.mfa_token is not None:
            # The engine moves the code into its own redacting secret store and gives it only
            # to steps whose tool declares the field. It takes the SecretStr as it is, so the
            # TUI never unwraps the code.
            inputs[MFA_FIELD] = request.mfa_token
        engine = WorkflowEngine(self._settings, self._get_runner())
        return await engine.run(
            request.workflow_path,
            inputs=inputs,
            events=events,
            allow_intrusive=request.allow_intrusive,
            run_id=run_id,
        )

    async def _run_tool(self, request: LaunchRequest, events: EventBus, run_id: str) -> RunResult:
        from gva.core.tool import registry
        from gva.scope import SafetyTier, Scope, ScopeGuard
        from gva.settings import LLMMode

        try:
            llm_mode = LLMMode(request.llm_mode) if request.llm_mode else None
        except ValueError:
            modes = ", ".join(mode.value for mode in LLMMode)
            raise ConfigError(f"Unknown LLM mode {request.llm_mode!r}. Use one of: {modes}.") from None
        spec = registry.get(request.name).spec
        inputs: dict[str, Any] = dict(request.inputs)
        if request.mfa_token is not None and MFA_FIELD in spec.input_model.model_fields:
            # Handed over as the SecretStr itself, so a validation error can never echo it.
            inputs[MFA_FIELD] = request.mfa_token
        # A passive tool's main input is a profile, a file or a query, not a host it contacts,
        # so it is neither turned into a scope nor checked as a target (as with ``gva scan``
        # without ``--target``). The tier check in the runner still applies.
        target = None if spec.tier is SafetyTier.PASSIVE else self._primary_value(spec.input_model, request)
        if request.scope_path is not None:
            scope = Scope.from_file(request.scope_path)
        else:
            scope = Scope.single_target(target) if target else Scope.passive_only()
        guard = ScopeGuard(scope, allow_intrusive_flag=request.allow_intrusive)
        if target:
            guard.check_target(target)
        return await self._get_runner().run_tool(
            request.name,
            inputs,
            guard,
            providers=request.providers or None,
            llm_mode=llm_mode,
            interactive=False,
            events=events,
            run_id=run_id,
        )

    @staticmethod
    def _primary_value(model: type[BaseModel], request: LaunchRequest) -> str | None:
        """The value typed into the tool's primary field (its target), if any."""
        for name, field in model.model_fields.items():
            extra = field.json_schema_extra
            if isinstance(extra, dict) and extra.get("primary"):
                return request.inputs.get(name) or None
        return None

    def diff(self, result: RunResult) -> Diff:
        from gva.store.findings_db import FindingsDB

        return FindingsDB(self._state_path).diff(result, self._previous.get(result.run_id))

    def scope_check(self, target: str, scope_path: Path | None) -> ScopeVerdict:
        from gva.errors import ScopeViolation
        from gva.scope import Scope, ScopeGuard

        scope = Scope.from_file(scope_path) if scope_path else Scope.passive_only()
        try:
            ScopeGuard(scope).check_target(target)
        except ScopeViolation as exc:
            return ScopeVerdict(target=target, allowed=False, detail=str(exc))
        return ScopeVerdict(target=target, allowed=True, detail="Allowed by the scope.")

    def intel_status(self) -> list[SnapshotAge]:
        from gva.intel.lookup import LocalIntel

        age = LocalIntel.open(self._settings.intel_db).snapshot_age_days()
        return [SnapshotAge(name="Oldest snapshot", age_days=age, stale=age is not None and age > self.STALE_DAYS)]
