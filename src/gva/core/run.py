"""Running tools: the per-run context, progress events and the ``Runner`` every interface calls.

The CLI, REST API, TUI, web UI and workflow engine all start work through ``Runner``; none
of them contains analysis logic. Progress flows out through ``EventBus`` as ``RunEvent``s,
which the API streams as server-sent events and the TUI and web UI render live.

``RunResult`` and ``Diff`` live in ``gva.core.results`` (Task 4).

Owned by Foundation Task 5 (``RunEvent``, ``EventBus``, ``RunContext``) and Task 10b
(``Runner``, which still raises ``NotImplementedError`` until then).
"""

from __future__ import annotations

import getpass
import inspect
import ipaddress
import logging
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal

import dns.asyncresolver
import dns.exception
import dns.name
import dns.resolver
import httpx
from pydantic import BaseModel, Field, ValidationError

from gva.core.results import RunResult
from gva.core.tool import ToolRegistry
from gva.core.tool import registry as default_registry
from gva.errors import RECOVERABLE_ERRORS, ConfigError, GVAError, PromptRequired, ToolUnavailable
from gva.llm.providers import ProviderRegistry
from gva.settings import LLMMode

if TYPE_CHECKING:
    from gva.core.findings import FindingSet
    from gva.core.pipeline import HybridPipeline
    from gva.core.progress import ProgressReporter
    from gva.scope import ScopeGuard
    from gva.settings import Settings

logger = logging.getLogger(__name__)

# DuckDB only comes with the ingest extra. Without it nothing can raise a DuckDB error, so there
# is nothing to catch, and the CLI must still start.
try:
    from duckdb import Error as DuckDBError
except ImportError:
    DATABASE_FAILURES: tuple[type[Exception], ...] = ()
else:
    DATABASE_FAILURES = (DuckDBError,)

# A run can fail in any tool, provider call or database write; interfaces report all of it as a
# failed run instead of crashing.
RUN_FAILURES: tuple[type[Exception], ...] = (*RECOVERABLE_ERRORS, httpx.HTTPError, *DATABASE_FAILURES, ExceptionGroup)

EventKind = Literal[
    "run_started",
    "step_started",
    "stage",
    "progress",
    "provider_done",
    "finding",
    "warning",
    "error",
    "run_finished",
]


class RunEvent(BaseModel):
    """One progress update from a run.

    ``kind`` says what happened. ``step_id`` is set inside workflows, ``provider`` for
    per-provider LLM events. ``data`` carries the details, for example
    ``{"stage": "B"}`` for a stage event, a serialised ``Finding`` for a finding event,
    ``{"task": "hosts", "current": 3, "total": 10, "unit": "hosts", ...}`` for a progress
    event (see ``gva.core.progress``), or ``{"exit_code": 0}`` for ``run_finished``.
    Never put secrets in ``message`` or ``data``.
    """

    run_id: str
    kind: EventKind
    step_id: str | None = None
    provider: str | None = None
    message: str = ""
    data: dict[str, Any] = Field(default_factory=dict)
    ts: datetime = Field(default_factory=lambda: datetime.now(UTC))


Subscriber = Callable[[RunEvent], Awaitable[None] | None]


class EventBus:
    """Fans run events out to subscribers. Sync and async callbacks are both accepted."""

    def __init__(self) -> None:
        self._subscribers: list[Subscriber] = []

    def subscribe(self, cb: Subscriber) -> Callable[[], None]:
        """Add a subscriber and return a function that removes it again."""
        self._subscribers.append(cb)

        def unsubscribe() -> None:
            if cb in self._subscribers:
                self._subscribers.remove(cb)

        return unsubscribe

    async def publish(self, event: RunEvent) -> None:
        """Deliver an event to every subscriber.

        A subscriber that raises is logged and skipped; it never breaks the run or the
        other subscribers.
        """
        # Iterate over a copy so a subscriber may unsubscribe while we publish.
        for cb in list(self._subscribers):
            try:
                result = cb(event)
                if inspect.isawaitable(result):
                    await result
            except RECOVERABLE_ERRORS:
                logger.exception("Event subscriber failed on %s event", event.kind)


@dataclass
class RunContext:
    """Everything ``Tool.collect`` may use during one run.

    ``guard`` is the run's scope guard, ``findings_input`` the upstream findings for tools
    that consume them (``score``, ``correlate``), ``interactive`` whether a human can answer
    prompts.
    """

    run_id: str
    settings: Settings
    guard: ScopeGuard
    llm_mode: LLMMode
    providers: list[str]
    events: EventBus
    findings_input: FindingSet | None = None
    interactive: bool = False
    _reporter: ProgressReporter | None = field(default=None, init=False, repr=False, compare=False)

    @property
    def progress(self) -> ProgressReporter:
        """This run's progress reporter: ``await ctx.progress.stage("resolving")``.

        Tools report what they are working on and how far they got; every interface shows it.
        """
        if self._reporter is None:
            from gva.core.progress import DEFAULT_EVENT_INTERVAL, ProgressReporter

            # Tests and embedders sometimes pass a stand-in for Settings; fall back to the default.
            interval = getattr(getattr(self.settings, "progress", None), "event_interval", DEFAULT_EVENT_INTERVAL)
            self._reporter = ProgressReporter(self.events, self.run_id, min_interval=interval)
        return self._reporter

    async def resolve(self, host: str) -> list[str]:
        """Resolve a hostname with dnspython's async resolver, then apply ``guard.check_resolved``.

        Returns the addresses; raises ``ScopeViolation`` if any of them is out of scope.
        """
        name = host.strip()
        if not name or len(name) > 253 or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
            raise ConfigError(f"Cannot resolve {host!r}: not a valid host name.")
        try:
            ipaddress.ip_address(name)
            addresses = [name]
        except ValueError:
            addresses = await self._lookup(name)
        self.guard.check_resolved(name, addresses)
        return addresses

    @staticmethod
    async def _lookup(name: str) -> list[str]:
        """Ask DNS for A and AAAA records. A family with no answer is skipped, no answer at all is an error."""
        addresses: list[str] = []
        for rdtype in ("A", "AAAA"):
            try:
                answer = await dns.asyncresolver.resolve(name, rdtype)
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
                continue
            except (dns.exception.SyntaxError, dns.name.NameTooLong) as err:
                raise ConfigError(f"Cannot resolve {name!r}: not a valid host name ({type(err).__name__}).") from err
            except dns.exception.DNSException as err:
                raise ToolUnavailable(f"Could not resolve {name!r}: {type(err).__name__}.") from err
            addresses.extend(record.to_text() for record in answer)
        if not addresses:
            raise ToolUnavailable(f"Could not resolve {name!r}: no A or AAAA records.")
        return addresses

    def prompt(self, message: str, secret: bool = False) -> str:
        """Ask the user for input (for example an MFA code).

        Raises ``PromptRequired`` straight away when the run is not interactive, so
        unattended runs fail fast instead of hanging.
        """
        if not self.interactive:
            raise PromptRequired(f"Input needed ({message!r}) but this run is not interactive.")
        return getpass.getpass(message) if secret else input(message)


class Runner:
    """Runs one tool end to end and returns its ``RunResult``.

    Order: ``check_available`` -> validate inputs -> ``guard.check_tier(tool.spec.tier)``
    -> ``collect`` -> ``analyse`` -> ``HybridPipeline.run``.
    """

    def __init__(
        self,
        settings: Settings,
        registry: ToolRegistry = default_registry,
        pipeline: HybridPipeline | None = None,
    ) -> None:
        """Keep the settings, the tool registry and the pipeline (built from settings when ``None``)."""
        self.settings = settings
        self.registry = registry
        self._pipeline = pipeline

    @property
    def pipeline(self) -> HybridPipeline:
        """The pipeline, built on first use so deterministic-only callers never pay for it."""
        if self._pipeline is None:
            from gva.core.pipeline import HybridPipeline
            from gva.intel.lookup import LocalIntel, NullIntel
            from gva.intel.standards import Standards
            from gva.llm.agents import AgentFactory

            factory = AgentFactory(ProviderRegistry(self.settings), self.settings)
            # Model claims are checked against the local snapshot when there is one, so a real CVE
            # id the snapshot knows can be verified rather than left unverifiable.
            path = self.settings.intel_db
            intel = LocalIntel(path) if path.is_file() else NullIntel()
            self._pipeline = HybridPipeline(factory, self.settings, Standards.load(), intel)
        return self._pipeline

    def _validate_inputs(self, model: type[BaseModel], inputs: dict[str, Any] | BaseModel) -> BaseModel:
        """Turn the caller's inputs into the tool's input model, or raise ``ConfigError``."""
        try:
            if isinstance(inputs, model):
                return inputs
            payload = inputs.model_dump() if isinstance(inputs, BaseModel) else inputs
            return model.model_validate(payload)
        except ValidationError as exc:
            raise ConfigError(f"invalid inputs: {exc}") from exc

    def _resolve_llm(
        self, requested: list[str] | None, mode: LLMMode | None, llm_enabled: bool
    ) -> tuple[LLMMode, list[str], dict[str, str]]:
        """Pick the usable providers and the mode. Auto mode means blind-reveal if any provider works."""
        names = self.settings.providers if requested is None else requested
        if not llm_enabled or mode is LLMMode.OFF or not names:
            return mode or LLMMode.OFF, [], {}
        providers = ProviderRegistry(self.settings)
        usable, reasons = providers.usable(providers.normalize(names))
        if mode is None:
            mode = LLMMode.BLIND_REVEAL if usable else LLMMode.OFF
        return mode, usable, reasons

    async def run_tool(
        self,
        name: str,
        inputs: dict[str, Any] | BaseModel,
        guard: ScopeGuard,
        *,
        providers: list[str] | None = None,
        llm_mode: LLMMode | None = None,
        findings_input: FindingSet | None = None,
        interactive: bool = False,
        events: EventBus | None = None,
        run_id: str | None = None,
    ) -> RunResult:
        """Run the named tool and return a ``RunResult`` of kind ``"tool"``.

        ``inputs`` given as a dict are validated against ``tool.spec.input_model``; a
        validation error surfaces as ``ConfigError``. ``llm_mode=None`` means blind-reveal
        when any requested provider is usable, otherwise off. ``run_id`` lets a caller
        (the API, the workflow engine) choose the ID up front; otherwise one is generated.
        A failure in the deterministic stages propagates as a ``GVAError``; LLM-stage
        failures are recorded in ``Ledger.errors`` and the run still succeeds.
        """
        tool = self.registry.get(name)
        tool.check_available()
        model_inputs = self._validate_inputs(tool.spec.input_model, inputs)
        guard.check_tier(tool.spec.tier)
        mode, usable, unusable = self._resolve_llm(providers, llm_mode, tool.spec.llm_enabled)

        rid = run_id or uuid.uuid4().hex
        bus = events or EventBus()
        ctx = RunContext(
            run_id=rid,
            settings=self.settings,
            guard=guard,
            llm_mode=mode,
            providers=usable,
            events=bus,
            findings_input=findings_input,
            interactive=interactive,
        )
        started = datetime.now(UTC)
        await bus.publish(RunEvent(run_id=rid, kind="run_started", message=name))
        try:
            await bus.publish(RunEvent(run_id=rid, kind="stage", message=f"{name}: collecting", data={"stage": "D"}))
            raw = await tool.collect(model_inputs, ctx)
            await bus.publish(RunEvent(run_id=rid, kind="stage", message=f"{name}: analysing what was collected"))
            report = tool.analyse(raw)
            ledger = await self.pipeline.run(tool, [(raw, report)], ctx)
        except Exception as exc:
            await bus.publish(RunEvent(run_id=rid, kind="error", message=f"{name}: {type(exc).__name__}"))
            if isinstance(exc, GVAError):
                raise
            raise GVAError(f"{name} failed: {type(exc).__name__}: {exc}") from exc
        await bus.publish(RunEvent(run_id=rid, kind="run_finished", message=name, data={"exit_code": 0}))
        return RunResult(
            run_id=rid,
            kind="tool",
            name=name,
            started=started,
            finished=datetime.now(UTC),
            ledger=ledger,
            reports=[report],
            errors={**unusable, **ledger.errors},
        )
