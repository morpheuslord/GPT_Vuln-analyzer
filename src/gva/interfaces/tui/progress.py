"""Live progress: a stage by provider grid, a task list and an event log, fed by RunEvents.

The grid shows the hybrid pipeline's stages per provider. Under it, every task that reports
counts (hosts probed, feeds downloaded, objects read, LLM batches) gets a bar, or a spinner
while its size is unknown; finished tasks fold into one summary line. The log keeps one line
per event, except ``progress`` events, which only update the task list and log once when
their task finishes.
"""

from __future__ import annotations

from typing import ClassVar

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Vertical
from textual.timer import Timer
from textual.widgets import RichLog, Static

from gva.core.results import RunResult
from gva.core.run import RunEvent
from gva.interfaces.cli.progress import human_count
from gva.interfaces.tui.models import LaunchRequest
from gva.interfaces.tui.safe import Safe
from gva.interfaces.tui.state import CellStatus, RunState, TaskProgress
from gva.interfaces.tui.theme import Look
from gva.report import coverage as cov


class ProgressView(Vertical):
    """Shows one run at a time. The grid reads from ``RunState``; the log keeps every event."""

    FRAMES: ClassVar[str] = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    NAME_WIDTH: ClassVar[int] = 22
    BAR_WIDTH: ClassVar[int] = 20
    # Rows of running tasks drawn at once; the rest are counted on one line.
    MAX_TASK_ROWS: ClassVar[int] = 8
    # Finished tasks named in the summary line; older ones are counted.
    MAX_FINISHED_NAMED: ClassVar[int] = 4

    def __init__(self) -> None:
        super().__init__(id="progress-view")
        self.state: RunState | None = None
        self.grid_plain = ""
        self.tasks_plain = ""
        self.summary_plain = ""
        self.title_plain = ""
        self.log_lines: list[str] = []
        self._frame = 0
        self._timer: Timer | None = None
        self._outcome: Text | None = None

    def compose(self) -> ComposeResult:
        yield Static(id="progress-title")
        yield Static(id="grid")
        yield Static(id="tasks")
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
        """Called after ``RunState.apply``: add the log line and redraw the grid and tasks.

        Progress events move the task list; only a finished task gets a log line, so a loop
        over thousands of hosts does not bury the stage messages and warnings.
        """
        who = event.provider or event.step_id or ""
        if event.kind == "progress":
            if not event.data.get("done"):
                self.redraw()
                return
            text = self._task_summary(event)
        else:
            text = event.message
        line = Safe.clean(f"{event.kind:<14}{who:<14}{text}", 600, oneline=True).rstrip()
        self.log_lines.append(line)
        self.query_one("#event-log", RichLog).write(Text(line))
        self.redraw()

    @staticmethod
    def _task_summary(event: RunEvent) -> str:
        data = event.data
        task = TaskProgress(
            key="",
            task=str(data.get("task") or "progress"),
            current=RunState.as_int(data.get("current")) or 0,
            total=RunState.as_int(data.get("total")),
            unit=str(data.get("unit") or ""),
            done=True,
        )
        note = f" ({event.message})" if event.message else ""
        return f"{task.task}: done, {ProgressView._counts(task, done=True)}{note}"

    def finish(self, result: RunResult, *, coverage: bool = True, samples: int = 3) -> None:
        """Show the outcome, then what each tool analysed (``coverage``), with up to ``samples``
        masked sample lines. With no findings each report reads "No findings in ..."."""
        self._stop_timer()
        count = len(result.ledger.findings)
        hypotheses = len(result.ledger.hypotheses)
        palette = Look.palette(self.app)
        out = Text()
        out.append(f"Finished. {count} finding{'s' if count != 1 else ''}", style="bold")
        plural = "es" if hypotheses != 1 else "is"
        out.append(f", {hypotheses} hypothes{plural}. Press 3 for the ledger.", style=palette.text)
        views = cov.views(result) if coverage else []
        if views:
            out.append(f"\n{cov.HEADING}", style="bold")
        for view in views:
            for number, line in enumerate(cov.text_block(view, samples, empty=count == 0)):
                # Every line is already cleaned; Text keeps it literal (no markup is parsed).
                out.append("\n" + line, style=palette.text if number == 0 else palette.muted)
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
            self._draw_tasks()

    def _set_title(self, text: Text) -> None:
        self.title_plain = text.plain
        self.query_one("#progress-title", Static).update(text)

    def redraw(self) -> None:
        self._draw_grid()
        self._draw_tasks()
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

    def _draw_tasks(self) -> None:
        palette = Look.palette(self.app)
        out = Text()
        state = self.state
        if state is not None:
            if state.activity and not state.finished:
                out.append("Now ", style=f"bold {palette.muted}")
                out.append(Safe.clean(state.activity, 200, oneline=True)[:160], style=palette.text)
                out.append("\n")
            running = list(state.tasks.values())
            for task in running[: self.MAX_TASK_ROWS]:
                out.append_text(self._task_row(task))
                out.append("\n")
            hidden = len(running) - self.MAX_TASK_ROWS
            if hidden > 0:
                out.append(f"{hidden} more task{'s' if hidden != 1 else ''} running\n", style=palette.muted)
            if state.dropped_tasks:
                out.append(f"{state.dropped_tasks} task updates not shown (too many tasks)\n", style=palette.muted)
            if state.finished_tasks:
                out.append_text(self._finished_line(state.finished_tasks))
        text = out.plain.rstrip("\n")
        out.rstrip()
        self.tasks_plain = text
        widget = self.query_one("#tasks", Static)
        widget.display = bool(text)
        widget.update(out)

    def _task_row(self, task: TaskProgress) -> Text:
        palette = Look.palette(self.app)
        row = Text()
        label = Safe.clean(task.label, 200, oneline=True)[: self.NAME_WIDTH - 1]
        row.append(f"{label:<{self.NAME_WIDTH}}", style=palette.text)
        percent = task.percent
        if percent is None:
            row.append(f"{self.FRAMES[self._frame]} ", style=palette.accent)
        else:
            filled = round(percent / 100 * self.BAR_WIDTH)
            row.append("█" * filled, style=palette.accent)
            row.append("░" * (self.BAR_WIDTH - filled), style=palette.muted)
            row.append(f" {percent:3.0f}% ", style=palette.text)
        row.append(self._counts(task), style=palette.text)
        if task.item:
            row.append("  " + Safe.clean(task.item, 200, oneline=True)[:60], style=palette.muted)
        return row

    def _finished_line(self, finished: list[TaskProgress]) -> Text:
        palette = Look.palette(self.app)
        named = finished[-self.MAX_FINISHED_NAMED :]
        parts = [f"{Safe.clean(task.label, 200, oneline=True)[:40]} {self._counts(task, done=True)}" for task in named]
        older = len(finished) - len(named)
        if older:
            parts.append(f"{older} more")
        line = Text("✓ ", style=palette.text)
        count = len(finished)
        line.append(f"{count} task{'s' if count != 1 else ''} done: ", style=f"bold {palette.muted}")
        line.append(", ".join(parts), style=palette.muted)
        return line

    @staticmethod
    def _counts(task: TaskProgress, done: bool = False) -> str:
        """``3/10 hosts`` or ``1.2 MB / 3.4 MB``; just the count while the total is unknown."""
        unit = Safe.clean(task.unit, 20, oneline=True)
        if task.total is None or (done and task.current >= task.total):
            return human_count(task.current, unit)
        if unit == "bytes":
            return f"{human_count(task.current, unit)} / {human_count(task.total, unit)}"
        return f"{task.current}/{task.total} {unit}".rstrip()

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
