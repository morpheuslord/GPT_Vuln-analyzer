"""Runs one workflow step: ``when``, fan-out, scope checks, retries, timeouts and ingest cursors."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ValidationError

from gva.errors import ConfigError, PromptRequired, ScopeViolation, ToolUnavailable
from gva.scope import SafetyTier

if TYPE_CHECKING:
    from gva.core.evidence import DeterministicReport
    from gva.core.findings import FindingSet
    from gva.core.run import RunContext
    from gva.core.tool import RawObservation, Tool, ToolRegistry
    from gva.workflow.expressions import ExpressionEvaluator
    from gva.workflow.schema import Step
    from gva.workflow.state import StateStore

INGEST_TOOL = "ingest"
NEXT_CURSOR_KIND = "ingest.next_cursor"
# Errors that retrying cannot fix: the input, the scope or the install is wrong.
NO_RETRY = (ScopeViolation, ConfigError, ToolUnavailable, PromptRequired)
_NO_ITEM = object()


@dataclass
class ItemResult:
    """What one invocation (the whole step, or one fan-out item) produced."""

    index: int
    raw: RawObservation | None = None
    report: DeterministicReport | None = None
    error: Exception | None = None
    attempts: int = 0

    @property
    def ok(self) -> bool:
        return self.error is None


@dataclass
class StepResult:
    """The outcome of a step. ``output`` is what later steps read as ``steps.<id>.output``."""

    step_id: str
    status: Literal["ok", "skipped", "failed"]
    output: Any = None
    items: list[ItemResult] = field(default_factory=list)
    skipped_reason: str | None = None
    tool: Tool[Any] | None = None

    @property
    def errors(self) -> list[Exception]:
        return [item.error for item in self.items if item.error is not None]

    @property
    def observations(self) -> list[tuple[RawObservation, DeterministicReport]]:
        return [(i.raw, i.report) for i in self.items if i.raw is not None and i.report is not None]


class ConcurrencyLimits:
    """A global cap on simultaneous tool invocations, plus optional caps per tool."""

    def __init__(self, global_limit: int, per_tool: Mapping[str, int] | None = None) -> None:
        self.global_limit = global_limit
        self._global = asyncio.Semaphore(global_limit)
        self._per_tool = {name: asyncio.Semaphore(cap) for name, cap in (per_tool or {}).items()}

    @asynccontextmanager
    async def slot(self, tool: str) -> AsyncIterator[None]:
        """Hold a place for one invocation. The per-tool slot comes first so a busy tool cannot starve others."""
        async with AsyncExitStack() as stack:
            if tool in self._per_tool:
                await stack.enter_async_context(self._per_tool[tool])
            await stack.enter_async_context(self._global)
            yield


class StepExecutor:
    """Runs steps for one workflow run. Every invocation passes ``ScopeGuard`` before the tool is touched."""

    def __init__(
        self,
        registry: ToolRegistry,
        ctx: RunContext,
        evaluator: ExpressionEvaluator,
        limits: ConcurrencyLimits,
        state: StateStore | None = None,
        max_items: int | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        backoff: float = 0.5,
        secrets: Mapping[str, str] | None = None,
    ) -> None:
        self._registry = registry
        self._ctx = ctx
        self._evaluator = evaluator
        self._limits = limits
        self._state = state
        self._max_items = max_items
        self._sleep = sleep
        self._backoff = backoff
        self._secrets = dict(secrets or {})

    async def execute(
        self, step: Step, context: Mapping[str, Any], findings_input: FindingSet | None = None
    ) -> StepResult:
        """Run a step against the current context. Item failures are captured, not raised."""
        if step.when is not None and not self._evaluator.evaluate_flag(step.when, context):
            return StepResult(step.id, "skipped", skipped_reason="'when' was false")
        tool = self._registry.get(step.tool)
        items = self._fan_out(step, context)
        fanned = step.for_each is not None
        if fanned and tool.spec.tier is not SafetyTier.PASSIVE and self._max_items and len(items) > self._max_items:
            raise ScopeViolation(
                f"step {step.id!r} fans out over {len(items)} items; the scope allows at most {self._max_items}"
            )
        ctx = replace(self._ctx, findings_input=findings_input)
        results = await self._run_items(step, tool, items, context, ctx)
        if fanned:
            output: Any = [self._project(r.raw) for r in results if r.ok and r.raw is not None]
        else:
            output = self._project(results[0].raw) if results[0].ok and results[0].raw is not None else None
        failed = any(not r.ok for r in results)
        status: Literal["ok", "failed"] = "failed" if failed and not step.continue_on_error else "ok"
        return StepResult(step.id, status, output=output, items=results, tool=tool)

    def _fan_out(self, step: Step, context: Mapping[str, Any]) -> list[Any]:
        if step.for_each is None:
            return [_NO_ITEM]
        value = step.for_each
        if isinstance(value, str):
            value = self._evaluator.evaluate_source(value, context)
        if value is None:
            return []
        if not isinstance(value, list):
            raise ConfigError(f"step {step.id!r}: for_each must give a list, got {type(value).__name__}")
        return value

    async def _run_items(
        self, step: Step, tool: Tool[Any], items: list[Any], context: Mapping[str, Any], ctx: RunContext
    ) -> list[ItemResult]:
        results: list[ItemResult] = [ItemResult(index=i) for i in range(len(items))]
        queue: asyncio.Queue[int] = asyncio.Queue()
        for index in range(len(items)):
            queue.put_nowait(index)

        async def worker() -> None:
            while True:
                try:
                    index = queue.get_nowait()
                except asyncio.QueueEmpty:
                    return
                results[index] = await self._run_item(step, tool, index, items[index], context, ctx)

        # A bounded pool of workers, so a huge list does not become a huge pile of tasks.
        async with asyncio.TaskGroup() as group:
            for _ in range(min(len(items), self._limits.global_limit)):
                group.create_task(worker())
        return results

    async def _run_item(
        self, step: Step, tool: Tool[Any], index: int, item: Any, context: Mapping[str, Any], ctx: RunContext
    ) -> ItemResult:
        result = ItemResult(index=index)
        try:
            scoped = dict(context) if item is _NO_ITEM else {**context, "item": item}
            inputs = self._evaluator.evaluate(step.with_, scoped)
            uri = self._attach_cursor(step, inputs)
            self._attach_secrets(tool, inputs)
            model = self._validate(tool, inputs)
            self._check_scope(tool, model)
            result.raw, result.report = await self._collect_with_retries(step, tool, model, ctx, result)
            self._stage_cursor(step, uri, result.report)
        except Exception as exc:  # a tool may fail in any way; the step decides what that means
            result.error = exc
        return result

    def _attach_secrets(self, tool: Tool[Any], inputs: Any) -> None:
        """Hand run-level secrets to tools that declare them, unless the step set the field itself."""
        if not isinstance(inputs, dict):
            return
        fields = tool.spec.input_model.model_fields
        for name, value in self._secrets.items():
            if name in fields and inputs.get(name) is None:
                inputs[name] = value

    @staticmethod
    def _validate(tool: Tool[Any], inputs: Any) -> BaseModel:
        if not isinstance(inputs, dict):
            raise ConfigError("step inputs must be a mapping")
        try:
            return tool.spec.input_model.model_validate(inputs)
        except ValidationError as exc:
            problems = "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors())
            raise ConfigError(f"bad inputs for tool {tool.spec.name!r}: {problems}") from exc

    def _check_scope(self, tool: Tool[Any], model: BaseModel) -> None:
        """Tier first, then the target. Passive tools read data, so their primary field is not a target."""
        guard = self._ctx.guard
        guard.check_tier(tool.spec.tier)
        if tool.spec.tier is SafetyTier.PASSIVE:
            return
        for name, info in type(model).model_fields.items():
            extra = info.json_schema_extra
            if isinstance(extra, dict) and extra.get("primary"):
                guard.check_target(str(getattr(model, name)))
                return

    async def _collect_with_retries(
        self, step: Step, tool: Tool[Any], model: BaseModel, ctx: RunContext, result: ItemResult
    ) -> tuple[RawObservation, DeterministicReport]:
        tool.check_available()
        last: Exception | None = None
        for attempt in range(step.retries + 1):
            result.attempts = attempt + 1
            if attempt:
                await self._sleep(min(self._backoff * 2 ** (attempt - 1), 30.0))
            try:
                async with self._limits.slot(step.tool):
                    raw = await asyncio.wait_for(tool.collect(model, ctx), timeout=step.timeout)
                return raw, tool.analyse(raw)
            except NO_RETRY:
                raise
            except TimeoutError as exc:
                last = TimeoutError(f"step {step.id!r} timed out after {step.timeout}s")
                last.__cause__ = exc
            except Exception as exc:
                last = exc
        assert last is not None
        raise last

    def _attach_cursor(self, step: Step, inputs: Any) -> str | None:
        """For ingest steps, fill ``cursor`` from the state store unless the workflow set one."""
        if step.tool != INGEST_TOOL or self._state is None or not isinstance(inputs, dict):
            return None
        uri = inputs.get("uri")
        if not isinstance(uri, str):
            return None
        if inputs.get("cursor") is None:
            saved = self._state.get_cursor(uri)
            if saved is not None:
                inputs["cursor"] = saved
        return uri

    def _stage_cursor(self, step: Step, uri: str | None, report: DeterministicReport) -> None:
        if step.tool != INGEST_TOOL or self._state is None or uri is None:
            return
        for fact in report.facts:
            if fact.kind == NEXT_CURSOR_KIND and fact.subject == uri:
                if not isinstance(fact.value, str):
                    raise ConfigError(f"ingest returned a cursor that is not text for {uri[:80]!r}")
                self._state.stage_cursor(uri, fact.value)

    @staticmethod
    def _project(raw: RawObservation | None) -> Any:
        """The JSON view of a tool's data that expressions read."""
        if raw is None or raw.data is None:
            return {}
        if isinstance(raw.data, BaseModel):
            return raw.data.model_dump(mode="json")
        return raw.data
