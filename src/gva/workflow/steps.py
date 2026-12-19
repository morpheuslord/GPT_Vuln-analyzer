"""Runs one workflow step: ``when``, fan-out, scope checks, retries, timeouts and ingest cursors."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import typing
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, SecretStr, ValidationError

from gva.core.run import RUN_FAILURES, EventBus
from gva.errors import ConfigError, PromptRequired, ScopeViolation, ToolUnavailable
from gva.scope import SafetyTier

if TYPE_CHECKING:
    from gva.core.evidence import DeterministicReport
    from gva.core.findings import FindingSet
    from gva.core.run import RunContext, RunEvent, Subscriber
    from gva.core.tool import FileRoot, RawObservation, Tool, ToolRegistry
    from gva.scope import ScopeGuard
    from gva.workflow.expressions import ExpressionEvaluator
    from gva.workflow.schema import Step
    from gva.workflow.state import StateStore

log = logging.getLogger(__name__)

INGEST_TOOL = "ingest"
NEXT_CURSOR_KIND = "ingest.next_cursor"
# Errors that retrying cannot fix: the input, the scope or the install is wrong.
NO_RETRY = (ScopeViolation, ConfigError, ToolUnavailable, PromptRequired)
_NO_ITEM = object()
# "host:port" (or "[v6]:port") as some tools take it, for example tls's ``target``.
_HOST_PORT = re.compile(r"^(?:\[(?P<v6>[0-9A-Fa-f:.]+)\]|(?P<host>[^:/\[\]]+)):(?P<port>\d{1,5})$")
# How much of a fan-out item a progress line shows.
MAX_ITEM_LABEL = 80


class StepEvents(EventBus):
    """The run's event bus as one step sees it.

    Every event published during the step (by the tool through ``ctx.progress`` or
    ``ctx.events``, or by the LLM stages) reaches the run's bus tagged with the step's ID, so
    every interface can tell which step it belongs to. The run's own lifecycle
    (``run_started`` and ``run_finished``) belongs to the engine: a step never announces it,
    because a viewer would take it for the end of the whole run.
    """

    LIFECYCLE: typing.ClassVar[frozenset[str]] = frozenset({"run_started", "run_finished"})

    def __init__(self, parent: EventBus, step_id: str) -> None:
        super().__init__()
        self.parent = parent
        self.step_id = step_id

    def subscribe(self, cb: Subscriber) -> Callable[[], None]:
        return self.parent.subscribe(cb)

    async def publish(self, event: RunEvent) -> None:
        if event.kind in self.LIFECYCLE:
            log.debug("dropped a %s event published inside step %s", event.kind, self.step_id)
            return
        if event.step_id is None:
            event = event.model_copy(update={"step_id": self.step_id})
        await self.parent.publish(event)


def step_context(ctx: RunContext, step_id: str, **changes: Any) -> RunContext:
    """A copy of the run's context for one step: its events carry ``step_id`` (see ``StepEvents``)."""
    parent = ctx.events.parent if isinstance(ctx.events, StepEvents) else ctx.events
    return replace(ctx, events=StepEvents(parent, step_id), **changes)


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


class TargetChecker:
    """Checks one tool invocation against the scope before anything is sent.

    The tier is always checked. For a non-passive tool the input field marked ``primary`` is
    the target: a string (host, IP, CIDR, URL or ``host:port``) or a list of them, each passed
    to ``ScopeGuard.check_target``. A non-passive tool with no primary field cannot be checked,
    so it is refused. Distinct targets are counted across the whole run and refused once
    ``max_hosts`` is reached. With a ``file_root`` (a server running the workflow), every local
    file the inputs name must also sit inside it.
    """

    def __init__(self, guard: ScopeGuard, max_hosts: int | None = None, file_root: FileRoot | None = None) -> None:
        self._guard = guard
        self._max_hosts = max_hosts
        self._file_root = file_root
        self._seen: set[str] = set()
        self._used = 0  # addresses counted so far; a CIDR counts as every address in it

    def check(self, tool: Tool[Any], model: BaseModel, *, count: bool = True) -> None:
        """Raise ``ScopeViolation`` (or ``ConfigError`` for a file outside the file root) unless
        this invocation is allowed. ``count=False`` only checks."""
        self._guard.check_tier(tool.spec.tier)
        if self._file_root is not None:
            self._file_root.check(tool.spec.name, model)
        if tool.spec.tier is SafetyTier.PASSIVE:
            return
        primary = self.primary_field(type(model))
        if primary is None:
            raise ScopeViolation(
                f"tool {tool.spec.name!r} marks no primary target field, "
                "so its target cannot be checked against the scope"
            )
        value = getattr(model, primary)
        targets = list(value) if isinstance(value, list | tuple | set | frozenset) else [value]
        if not targets:
            raise ScopeViolation(f"tool {tool.spec.name!r} was given no target in {primary!r}")
        for target in targets:
            self._check_one(tool.spec.name, primary, target, count)

    @staticmethod
    def primary_field(model: type[BaseModel]) -> str | None:
        """The input field marked ``json_schema_extra={"primary": True}``, if any."""
        for name, info in model.model_fields.items():
            extra = info.json_schema_extra
            if isinstance(extra, dict) and extra.get("primary"):
                return name
        return None

    def _check_one(self, tool: str, field_name: str, target: Any, count: bool) -> None:
        if target is None or isinstance(target, SecretStr):
            raise ScopeViolation(
                f"tool {tool!r} needs a target in {field_name!r} that can be checked against the scope"
            )
        text = str(target).strip()
        match = _HOST_PORT.fullmatch(text) if "://" not in text else None
        weight = 1
        if match is not None:
            host = match.group("v6") or match.group("host")
            self._guard.check_target(host)
            self._guard.check_port(int(match.group("port")))
            key = host.lower()
        else:
            parsed = self._guard.check_target(text)
            key = (getattr(parsed, "host", None) or getattr(parsed, "value", None) or text).lower()
            if getattr(parsed, "kind", None) == "cidr":
                weight = ipaddress.ip_network(key, strict=False).num_addresses
        if not count or key in self._seen:
            return
        if self._max_hosts is not None and self._used + weight > self._max_hosts:
            raise ScopeViolation(
                f"the scope allows at most {self._max_hosts} hosts per run; {text[:80]!r} would pass it"
            )
        self._seen.add(key)
        self._used += weight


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
        secrets: Mapping[str, SecretStr | str] | None = None,
        file_root: FileRoot | None = None,
    ) -> None:
        self._registry = registry
        self._ctx = ctx
        self._evaluator = evaluator
        self._limits = limits
        self._state = state
        self._max_items = max_items
        self._sleep = sleep
        self._backoff = backoff
        self._secrets = {name: v if isinstance(v, SecretStr) else SecretStr(v) for name, v in (secrets or {}).items()}
        self.targets = TargetChecker(ctx.guard, max_items, file_root)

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
        ctx = step_context(self._ctx, step.id, findings_input=findings_input)
        await ctx.progress.stage(f"{step.tool}: collecting", stage="D")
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
        # A fan-out reports how many of its items are done; a single invocation has nothing to count.
        counter = ctx.progress.task("items", len(items), "items") if step.for_each is not None else None
        if counter is not None:
            await counter.start()

        async def worker() -> None:
            while True:
                try:
                    index = queue.get_nowait()
                except asyncio.QueueEmpty:
                    return
                results[index] = await self._run_item(step, tool, index, items[index], context, ctx)
                if counter is not None:
                    error = results[index].error
                    await counter.advance(
                        item=self._item_label(index, items[index]),
                        message=f"failed ({type(error).__name__})" if error is not None else "",
                    )

        # A bounded pool of workers, so a huge list does not become a huge pile of tasks.
        async with asyncio.TaskGroup() as group:
            for _ in range(min(len(items), self._limits.global_limit)):
                group.create_task(worker())
        if counter is not None:
            failed = sum(1 for result in results if result.error is not None)
            await counter.done(f"{failed} failed" if failed else "")
        return results

    def _item_label(self, index: int, item: Any) -> str:
        """What a progress line calls a fan-out item: a plain value as written, anything else by number.

        A structured item can carry anything an earlier step produced, so only scalars are
        shown, cut short, with any run secret hidden.
        """
        if isinstance(item, str | int | float) and not isinstance(item, bool):
            text = str(item)
            for secret in self._secrets.values():
                value = secret.get_secret_value()
                if value:
                    text = text.replace(value, "[redacted]")
            return f"{index + 1}: {text[:MAX_ITEM_LABEL]}"
        return f"item {index + 1}"

    async def _run_item(
        self, step: Step, tool: Tool[Any], index: int, item: Any, context: Mapping[str, Any], ctx: RunContext
    ) -> ItemResult:
        result = ItemResult(index=index)
        try:
            scoped = dict(context) if item is _NO_ITEM else {**context, "item": item}
            inputs = self._evaluator.evaluate(step.with_, scoped)
            uri = self._attach_cursor(step, inputs)
            self.attach_secrets(tool, inputs, self._secrets)
            model = self.validate_inputs(tool, inputs)
            self.targets.check(tool, model)
            result.raw, result.report = await self._collect_with_retries(step, tool, model, ctx, result)
            self._stage_cursor(step, uri, result.report)
        except RUN_FAILURES as exc:  # a tool may fail in any way; the step decides what that means
            result.error = exc
        return result

    @classmethod
    def attach_secrets(cls, tool: Tool[Any], inputs: Any, secrets: Mapping[str, SecretStr]) -> None:
        """Hand run-level secrets to tools that declare them, unless the step set the field itself.

        The value goes in as ``SecretStr`` when the field is typed that way (the convention), so
        it never shows in a repr or a log line; a plain ``str`` field gets the bare text.
        """
        if not isinstance(inputs, dict):
            return
        fields = tool.spec.input_model.model_fields
        for name, secret in secrets.items():
            if name in fields and inputs.get(name) is None:
                wants_secret = cls._mentions_secret(fields[name].annotation)
                inputs[name] = secret if wants_secret else secret.get_secret_value()

    @staticmethod
    def _mentions_secret(annotation: Any) -> bool:
        if annotation is SecretStr:
            return True
        return any(arg is SecretStr for arg in typing.get_args(annotation))

    @staticmethod
    def validate_inputs(tool: Tool[Any], inputs: Any) -> BaseModel:
        """Build the tool's input model. Problems name the field, never the value (it may be secret)."""
        if not isinstance(inputs, dict):
            raise ConfigError(f"inputs for tool {tool.spec.name!r} must be a mapping")
        try:
            return tool.spec.input_model.model_validate(inputs)
        except ValidationError as exc:
            problems = "; ".join(
                f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}"
                for e in exc.errors(include_input=False, include_url=False)
            )
            raise ConfigError(f"bad inputs for tool {tool.spec.name!r}: {problems}") from None

    async def _collect_with_retries(
        self, step: Step, tool: Tool[Any], model: BaseModel, ctx: RunContext, result: ItemResult
    ) -> tuple[RawObservation, DeterministicReport]:
        tool.check_available()
        last: Exception | None = None
        for attempt in range(step.retries + 1):
            result.attempts = attempt + 1
            if attempt:
                wait = min(self._backoff * 2 ** (attempt - 1), 30.0)
                # Only the error's type: its text may quote what a target sent back.
                await ctx.progress.warning(
                    f"{step.id}: attempt {attempt} of {step.retries + 1} failed ({type(last).__name__}); "
                    f"retrying in {wait:g}s",
                    attempt=attempt,
                    attempts=step.retries + 1,
                    wait=wait,
                )
                await self._sleep(wait)
            try:
                async with self._limits.slot(step.tool):
                    raw = await asyncio.wait_for(tool.collect(model, ctx), timeout=step.timeout)
                return raw, tool.analyse(raw)
            except NO_RETRY:
                raise
            except TimeoutError as exc:
                last = TimeoutError(f"step {step.id!r} timed out after {step.timeout}s")
                last.__cause__ = exc
            except RUN_FAILURES as exc:
                last = exc
        # The loop runs at least once, so ``last`` is always set here; the check keeps that explicit.
        if last is None:
            raise RuntimeError(f"step {step.id!r} ran no attempts")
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
