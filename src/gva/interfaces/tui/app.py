"""The Textual application: six views, one run at a time, everything reachable by keyboard."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import ClassVar

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.widgets import Footer, TabbedContent, TabPane
from textual.worker import Worker

from gva.core.results import Diff, RunResult
from gva.core.run import EventBus, RunEvent
from gva.interfaces.tui.backend import TuiBackend
from gva.interfaces.tui.launch import LaunchView
from gva.interfaces.tui.ledger import LedgerView
from gva.interfaces.tui.models import LaunchRequest
from gva.interfaces.tui.panels import DiffView, HelpScreen, IntelView, ScopeView
from gva.interfaces.tui.progress import ProgressView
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

    BINDINGS: ClassVar[list[Binding]] = [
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

    def _redraw_views(self) -> None:
        for view in (self.progress, self.ledger, self.query_one(DiffView), self.query_one(ScopeView), self.query_one(IntelView)):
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

    # ---- running ----

    def action_run(self) -> None:
        request = self.query_one(LaunchView).request_launch()
        if request is not None:
            self.start_run(request)

    def start_run(self, request: LaunchRequest) -> None:
        if self._worker is not None and self._worker.is_running:
            self.notify("A run is already in progress. Press escape to cancel it first.", severity="warning")
            return
        run_id = uuid.uuid4().hex[:12]
        self.run_state = RunState(run_id)
        self.progress.begin(request, self.run_state)
        bus = self._bus_factory()
        unsubscribe = bus.subscribe(self._on_event)
        self.action_pane("progress")
        self._worker = self.run_worker(self._execute(request, bus, run_id, unsubscribe), name="run")

    def _on_event(self, event: RunEvent) -> None:
        if self.run_state is not None:
            self.run_state.apply(event)
            self.progress.on_event(event)

    async def _execute(self, request: LaunchRequest, bus: EventBus, run_id: str, unsubscribe: Callable[[], None]) -> None:
        try:
            result = await self.backend.start(request, bus, run_id)
        except asyncio.CancelledError:
            self.progress.cancelled()
            raise
        except Exception as exc:
            self.progress.fail(str(exc) or type(exc).__name__)
            return
        finally:
            unsubscribe()
        self.result = result
        try:
            self.diff = self.backend.diff(result)
        except Exception as exc:
            self.diff = None
            self.notify(f"Could not compare with the previous run: {exc}", severity="warning")
        self.ledger.load(result)
        self.query_one(DiffView).load(result.name, self.diff)
        self.progress.finish(result)

    def action_cancel_run(self) -> None:
        if self._worker is not None and self._worker.is_running:
            self._worker.cancel()
