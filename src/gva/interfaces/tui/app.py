"""The Textual application: six views, one run at a time, everything reachable by keyboard."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable, Iterable
from functools import partial
from pathlib import Path
from typing import Any, ClassVar

from textual.app import App, ComposeResult, SystemCommand
from textual.binding import Binding, BindingType
from textual.screen import Screen
from textual.widgets import Footer, TabbedContent, TabPane
from textual.worker import Worker

from gva.core.results import Diff, RunResult
from gva.core.run import RUN_FAILURES, EventBus, RunEvent
from gva.errors import PromptRequired
from gva.interfaces.tui.backend import TuiBackend
from gva.interfaces.tui.launch import LaunchView
from gva.interfaces.tui.ledger import LedgerView
from gva.interfaces.tui.models import LaunchRequest
from gva.interfaces.tui.panels import DiffView, HelpScreen, IntelView, ScopeView
from gva.interfaces.tui.progress import ProgressView
from gva.interfaces.tui.prompt import MfaAnswer, MfaPrompt
from gva.interfaces.tui.safe import Safe
from gva.interfaces.tui.state import RunState
from gva.interfaces.tui.theme import CHALK, HARBOUR


class GvaTuiApp(App[None]):
    """Launch a tool or workflow, watch it, and read the ledger it produces."""

    CSS_PATH = Path(__file__).with_name("theme.tcss")
    TITLE = "GVA"

    # key, pane id, tab title, widget to focus when the pane opens
    PANES: ClassVar[tuple[tuple[str, str, str, str], ...]] = (
        ("1", "launch", "1 Launch", "#picker"),
        ("2", "progress", "2 Progress", "#event-log"),
        ("3", "ledger", "3 Ledger", "#ledger-table"),
        ("4", "diff", "4 Diff", "#diff-body"),
        ("5", "scope", "5 Scope", "#scope-target"),
        ("6", "intel", "6 Intel", "#intel-body"),
    )

    # Command palette entries: title, help line, app action. Every key binding has one.
    PALETTE: ClassVar[tuple[tuple[str, str, str], ...]] = (
        ("Launch view", "Pick a tool or workflow and fill its inputs (1)", "pane('launch')"),
        ("Progress view", "Watch the current run (2)", "pane('progress')"),
        ("Ledger view", "Read the findings of the last run (3)", "pane('ledger')"),
        ("Diff view", "Compare the last run with the one before it (4)", "pane('diff')"),
        ("Scope view", "Check a target against a scope file (5)", "pane('scope')"),
        ("Intel view", "See how old the offline intel snapshots are (6)", "pane('intel')"),
        ("Run", "Run the highlighted tool or workflow (ctrl+r)", "run"),
        ("Cancel run", "Stop the run in progress (escape)", "cancel_run"),
        ("Toggle theme", "Switch between the dark and light theme (t)", "toggle_theme"),
        ("Help", "Show every key (?)", "help"),
        ("Show evidence", "Ledger: show or hide the evidence for a finding (e)", "ledger('evidence')"),
        ("Toggle hypotheses", "Ledger: switch between findings and hypotheses (h)", "ledger('hypotheses')"),
        ("Cycle state filter", "Ledger: filter by reconciliation state (d)", "ledger('state_filter')"),
        ("Filter findings", "Ledger: filter by subject or title (/)", "ledger('text_filter')"),
        ("Reload intel", "Read the intel snapshot ages again (r on the Intel view)", "reload_intel"),
    )

    # Textual's own palette entries that the GVA entries replace. Its theme picker would offer
    # themes the badge colours were never designed for; "t" and "Toggle theme" cover ours.
    HIDDEN_SYSTEM_COMMANDS: ClassVar[frozenset[str]] = frozenset({"Theme"})

    BINDINGS: ClassVar[list[BindingType]] = [
        *(Binding(key, f"pane('{pane}')", title, show=False) for key, pane, title, _ in PANES),
        Binding("ctrl+r", "run", "Run"),
        Binding("escape", "cancel_run", "Cancel", show=False),
        Binding("t", "toggle_theme", "Theme"),
        Binding("question_mark", "help", "Help"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(
        self,
        backend: TuiBackend,
        theme_name: str = HARBOUR.name,
        bus_factory: Callable[[], EventBus] = EventBus,
    ) -> None:
        super().__init__()
        self.backend = backend
        self._start_theme = theme_name if theme_name in (HARBOUR.name, CHALK.name) else HARBOUR.name
        self._bus_factory = bus_factory
        self.run_state: RunState | None = None
        self.result: RunResult | None = None
        self.diff: Diff | None = None
        self._worker: Worker[None] | None = None
        # The request being run, kept only while it runs so its MFA code can be redacted.
        self._active: LaunchRequest | None = None

    def compose(self) -> ComposeResult:
        with TabbedContent(id="tabs", initial="launch"):
            with TabPane("1 Launch", id="launch"):
                yield LaunchView(self.backend)
            with TabPane("2 Progress", id="progress"):
                yield ProgressView()
            with TabPane("3 Ledger", id="ledger"):
                yield LedgerView()
            with TabPane("4 Diff", id="diff"):
                yield DiffView()
            with TabPane("5 Scope", id="scope"):
                yield ScopeView(self.backend)
            with TabPane("6 Intel", id="intel"):
                yield IntelView(self.backend)
        yield Footer()

    def on_mount(self) -> None:
        self.register_theme(HARBOUR)
        self.register_theme(CHALK)
        self.theme = self._start_theme
        # The panes finish composing after the app mounts, so redraw once they exist.
        self.call_after_refresh(self._redraw_views)

    # ---- views ----

    @property
    def progress(self) -> ProgressView:
        return self.query_one(ProgressView)

    @property
    def ledger(self) -> LedgerView:
        return self.query_one(LedgerView)

    @property
    def running(self) -> bool:
        return self._worker is not None and self._worker.is_running

    def _redraw_views(self) -> None:
        panels = (self.query_one(DiffView), self.query_one(ScopeView), self.query_one(IntelView))
        for view in (self.progress, self.ledger, *panels):
            view.redraw()

    def action_pane(self, pane: str) -> None:
        self.query_one(TabbedContent).active = pane
        target = next(selector for _, name, _, selector in self.PANES if name == pane)
        self.call_after_refresh(self._focus, target)

    def _focus(self, selector: str) -> None:
        matches = self.query(selector)
        if matches:
            matches.first().focus()

    def action_toggle_theme(self) -> None:
        self.theme = CHALK.name if self.theme == HARBOUR.name else HARBOUR.name
        self._redraw_views()

    def action_help(self) -> None:
        self.push_screen(HelpScreen())

    def action_ledger(self, action: str) -> None:
        """Open the ledger and run one of its actions (used by the command palette)."""
        self.action_pane("ledger")
        getattr(self.ledger, f"action_{action}")()

    def action_reload_intel(self) -> None:
        self.action_pane("intel")
        self.query_one(IntelView).reload()

    def get_system_commands(self, screen: Screen[Any]) -> Iterable[SystemCommand]:
        """Textual's own palette entries, minus the ones GVA replaces, plus one per GVA action."""
        for command in super().get_system_commands(screen):
            if command.title not in self.HIDDEN_SYSTEM_COMMANDS:
                yield command
        for title, help_text, action in self.PALETTE:
            yield SystemCommand(title, help_text, partial(self.run_action, action))

    # ---- running ----

    def action_run(self) -> None:
        if self.running:
            self.notify("A run is already in progress. Press escape to cancel it first.", severity="warning")
            return
        launch = self.query_one(LaunchView)
        request = launch.request_launch()
        if request is None:
            return
        mfa = launch.mfa_field_for(request)
        if mfa is None:
            self.start_run(request)
        else:
            self.ask_for_mfa(request, required=mfa.required)

    def ask_for_mfa(self, request: LaunchRequest, required: bool, reason: str = "") -> None:
        """Ask for the MFA code in a masked prompt, then start the run with it."""

        def answered(answer: MfaAnswer | None) -> None:
            if answer is None:
                self.query_one(LaunchView).show_error("Run not started: the MFA prompt was cancelled.")
                return
            self.start_run(request.with_mfa(answer.token))

        self.push_screen(MfaPrompt(request.name, required=required, reason=reason), answered)

    def start_run(self, request: LaunchRequest) -> None:
        if self.running:
            self.notify("A run is already in progress. Press escape to cancel it first.", severity="warning")
            return
        run_id = uuid.uuid4().hex[:12]
        self.run_state = RunState(run_id)
        self._active = request
        self.progress.begin(request, self.run_state)
        bus = self._bus_factory()
        unsubscribe = bus.subscribe(self._on_event)
        self.action_pane("progress")
        self._worker = self.run_worker(self._execute(request, bus, run_id, unsubscribe), name="run")

    def _on_event(self, event: RunEvent) -> None:
        if self.run_state is None:
            return
        active = self._active
        if active is not None and active.mfa_token is not None:
            update: dict[str, Any] = {
                "message": active.redact(event.message),
                "provider": active.redact(event.provider) if event.provider else event.provider,
                "step_id": active.redact(event.step_id) if event.step_id else event.step_id,
            }
            if event.kind == "progress":
                # The task list shows the task name and item, so they are redacted the same way.
                data = dict(event.data)
                for key in ("task", "item"):
                    if isinstance(data.get(key), str):
                        data[key] = active.redact(data[key])
                update["data"] = data
            event = event.model_copy(update=update)
        self.run_state.apply(event)
        self.progress.record(event)

    async def _execute(
        self, request: LaunchRequest, bus: EventBus, run_id: str, unsubscribe: Callable[[], None]
    ) -> None:
        try:
            result = await self.backend.start(request, bus, run_id)
        except asyncio.CancelledError:
            self.progress.cancelled()
            raise
        except PromptRequired as exc:
            self.progress.fail(request.redact(str(exc)) or type(exc).__name__)
            if self._can_retry_with_mfa(request):
                reason = "The run stopped because it needs an MFA code. Enter one to run it again."
                self.call_later(self.ask_for_mfa, request, True, reason)
            return
        except RUN_FAILURES as exc:
            self.progress.fail(request.redact(str(exc)) or type(exc).__name__)
            return
        finally:
            unsubscribe()
            self._active = None
        self.result = result
        try:
            self.diff = self.backend.diff(result)
        except RUN_FAILURES as exc:
            self.diff = None
            message = Safe.clean(f"Could not compare with the previous run: {exc}", 300, oneline=True)
            self.notify(message, severity="warning", markup=False)
        self.ledger.load(result)
        self.query_one(DiffView).load(result.name, self.diff)
        show, samples = self.backend.coverage_display()
        self.progress.finish(result, coverage=show, samples=samples)

    def _can_retry_with_mfa(self, request: LaunchRequest) -> bool:
        """A run that stopped for a prompt is worth asking again only if the code can reach it."""
        if request.mfa_token is not None:
            return False
        if request.kind == "workflow":
            return True
        info = self.query_one(LaunchView).tool_info(request.name)
        return info is not None and info.mfa_field is not None

    def action_cancel_run(self) -> None:
        # ``running`` already implies a worker; checking it again here also tells the type checker.
        if self.running and self._worker is not None:
            self._worker.cancel()
