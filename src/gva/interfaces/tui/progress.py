"""Live progress: a stage by provider grid and an event log, fed by RunEvents."""

from __future__ import annotations

from typing import ClassVar

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Vertical
from textual.timer import Timer
from textual.widgets import RichLog, Static

from gva.core.results import RunResult
from gva.core.run import RunEvent
from gva.interfaces.tui.models import LaunchRequest
from gva.interfaces.tui.safe import Safe
from gva.interfaces.tui.state import CellStatus, RunState
from gva.interfaces.tui.theme import Look


class ProgressView(Vertical):
    """Shows one run at a time. The grid reads from ``RunState``; the log keeps every event."""

    FRAMES: ClassVar[str] = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    NAME_WIDTH: ClassVar[int] = 22

    def __init__(self) -> None:
        super().__init__(id="progress-view")
        self.state: RunState | None = None
        self.grid_plain = ""
        self.summary_plain = ""
        self.title_plain = ""
        self.log_lines: list[str] = []
        self._frame = 0
        self._timer: Timer | None = None
        self._outcome: Text | None = None

    def compose(self) -> ComposeResult:
        yield Static(id="progress-title")
        yield Static(id="grid")
        yield RichLog(id="event-log", markup=False, highlight=False, wrap=True, max_lines=2000)
        yield Static(id="run-summary")

    def on_mount(self) -> None:
        self.redraw()

    def begin(self, request: LaunchRequest, state: RunState) -> None:
        self.state = state
        self._outcome = None
        self.log_lines = []
        self.query_one("#event-log", RichLog).clear()
        self._set_title(Safe.text(f"Running {request.name}", style="bold"))
        self._stop_timer()
        self._timer = self.set_interval(0.12, self._tick)
        self.redraw()

    def record(self, event: RunEvent) -> None:
        """Called after ``RunState.apply``: add the log line and redraw the grid."""
        who = event.provider or event.step_id or ""
        line = Safe.clean(f"{event.kind:<14}{who:<14}{event.message}", 600, oneline=True).rstrip()
        self.log_lines.append(line)
        self.query_one("#event-log", RichLog).write(Text(line))
        self.redraw()

    def finish(self, result: RunResult) -> None:
        self._stop_timer()
        count = len(result.ledger.findings)
        hypotheses = len(result.ledger.hypotheses)
        palette = Look.palette(self.app)
        out = Text()
        out.append(f"Finished. {count} finding{'s' if count != 1 else ''}", style="bold")
        plural = "es" if hypotheses != 1 else "is"
        out.append(f", {hypotheses} hypothes{plural}. Press 3 for the ledger.", style=palette.text)
        self._outcome = out
        self.redraw()

    def fail(self, message: str) -> None:
        self._stop_timer()
        self._outcome = Safe.text(f"The run failed: {message}", style=f"bold {Look.palette(self.app).accent}")
        self.log_lines.append(Safe.clean(f"failed        {message}"))
        self.query_one("#event-log", RichLog).write(Text(self.log_lines[-1]))
        self.redraw()

    def cancelled(self) -> None:
        self._stop_timer()
        self._outcome = Text("Run cancelled.", style=f"bold {Look.palette(self.app).accent}")
        self.redraw()

    def _stop_timer(self) -> None:
        if self._timer is not None:
            self._timer.stop()
            self._timer = None

    def _tick(self) -> None:
        if self.state is not None and not self.state.finished:
            self._frame = (self._frame + 1) % len(self.FRAMES)
            self._draw_grid()

    def _set_title(self, text: Text) -> None:
        self.title_plain = text.plain
        self.query_one("#progress-title", Static).update(text)

    def redraw(self) -> None:
        self._draw_grid()
        palette = Look.palette(self.app)
        if self.state is None:
            self._set_title(Text("No run yet", style="bold"))
            summary = Text("Press 1, pick a tool or workflow, then press ctrl+r.", style=palette.muted)
        else:
            summary = self._outcome or Text(
                f"{self.state.findings} finding{'s' if self.state.findings != 1 else ''} so far. Escape cancels.",
                style=palette.muted,
            )
        self.summary_plain = summary.plain
        self.query_one("#run-summary", Static).update(summary)

    def _draw_grid(self) -> None:
        palette = Look.palette(self.app)
        out = Text()
        state = self.state
        if state is None or not state.rows:
            out.append("Waiting for the first event." if state is not None else "", style=palette.muted)
        else:
            out.append(" " * self.NAME_WIDTH)
            for stage in RunState.STAGES:
                out.append(f" {stage} ", style=f"bold {palette.muted}")
            out.append("\n")
            for row in state.rows:
                out.append(f"{Safe.clean(row, self.NAME_WIDTH - 2, oneline=True):<{self.NAME_WIDTH}}")
                for stage in RunState.STAGES:
                    out.append_text(self._cell(state.status(row, stage)))
                out.append("\n")
            if state.dropped_notes:
                out.append(f"{state.dropped_notes} older notes dropped\n", style=palette.muted)
        self.grid_plain = out.plain
        self.query_one("#grid", Static).update(out)

    def _cell(self, status: CellStatus) -> Text:
        palette = Look.palette(self.app)
        match status:
            case CellStatus.DONE:
                return Text(" ● ", style=palette.text)
            case CellStatus.RUNNING:
                return Text(f" {self.FRAMES[self._frame]} ", style=palette.accent)
            case CellStatus.FAILED:
                return Text(" ✕ ", style=palette.failure)
            case CellStatus.SKIPPED:
                # An en dash, written as an escape so it is not mistaken for a hyphen.
                return Text(" \u2013 ", style=palette.muted)
            case _:
                return Text(" · ", style=palette.muted)
