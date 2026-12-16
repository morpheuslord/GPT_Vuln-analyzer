"""Running tools: the per-run context, progress events and the ``Runner`` every interface calls.

The CLI, REST API, TUI, web UI and workflow engine all start work through ``Runner``; none
of them contains analysis logic. Progress flows out through ``EventBus`` as ``RunEvent``s,
which the API streams as server-sent events and the TUI and web UI render live.

``RunResult`` and ``Diff`` live in ``gva.core.results`` (Task 4).

Owned by Foundation Task 5 (``RunEvent``, ``EventBus``, ``RunContext``) and Task 10b
(``Runner``). ``RunEvent`` is complete; the rest raises ``NotImplementedError`` until then.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, Field

from gva.core.tool import ToolRegistry
from gva.core.tool import registry as default_registry

if TYPE_CHECKING:
    from gva.core.findings import FindingSet
    from gva.core.pipeline import HybridPipeline
    from gva.core.results import RunResult
    from gva.scope import ScopeGuard
    from gva.settings import LLMMode, Settings

EventKind = Literal[
    "run_started",
    "step_started",
    "stage",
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
    or ``{"exit_code": 0}`` for ``run_finished``. Never put secrets in ``message`` or ``data``.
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
        raise NotImplementedError("Task 5")

    async def publish(self, event: RunEvent) -> None:
        """Deliver an event to every subscriber.

        A subscriber that raises is logged and skipped; it never breaks the run or the
        other subscribers.
        """
        raise NotImplementedError("Task 5")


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

    async def resolve(self, host: str) -> list[str]:
        """Resolve a hostname with dnspython's async resolver, then apply ``guard.check_resolved``.

        Returns the addresses; raises ``ScopeViolation`` if any of them is out of scope.
        """
        raise NotImplementedError("Task 5")

    def prompt(self, message: str, secret: bool = False) -> str:
        """Ask the user for input (for example an MFA code).

        Raises ``PromptRequired`` straight away when the run is not interactive, so
        unattended runs fail fast instead of hanging.
        """
        raise NotImplementedError("Task 5")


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
        raise NotImplementedError("Task 10b")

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
        raise NotImplementedError("Task 10b")
