"""Live progress on the command line, drawn from a run's ``RunEvent``s.

Everything goes to stderr, so a report printed or piped on stdout stays clean. What is shown
depends on ``ProgressMode``:

``bar``
    Live spinners and bars (rich) for every task that reports counts, with stage lines,
    warnings and provider results printed above them. Bars disappear when the command ends;
    the lines stay.
``plain``
    One line per stage and, per task, a line at most every ``plain_interval`` seconds plus the
    final count. Made for CI logs and pipes: no colour, no cursor movement.
``auto``
    ``bar`` when stderr is a terminal, ``plain`` otherwise.
``off``
    Nothing until the end. ``--quiet`` always means off.

``--verbose`` shows every event (each item a tool works on, each finding as it is found,
every provider event) and turns on GVA's own log messages at INFO level.

Every string that came from a target or a feed is passed through ``Normaliser`` and printed as
literal text, so nothing a target sends back can style or move the terminal.
"""

from __future__ import annotations

import logging
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import TYPE_CHECKING, Annotated, Any, TextIO

import typer
from rich.console import Console as RichConsole
from rich.progress import BarColumn, Progress, ProgressColumn, SpinnerColumn, TaskID, TextColumn, TimeElapsedColumn
from rich.text import Text

from gva.errors import RECOVERABLE_ERRORS
from gva.llm.quarantine import Normaliser
from gva.settings import ProgressMode

if TYPE_CHECKING:
    from rich.progress import Task

    from gva.core.run import EventBus, RunEvent
    from gva.settings import Settings

MAX_TEXT = 300

ProgressOption = Annotated[
    ProgressMode | None,
    typer.Option(
        "--progress",
        help="Live progress on stderr: auto, bar, plain or off (default: settings, then auto).",
        case_sensitive=False,
    ),
]
VerboseOption = Annotated[
    bool, typer.Option("--verbose", "-v", help="Show every progress event, each finding as found, and debug logs.")
]


def human_count(value: float, unit: str) -> str:
    """``3_400_000, "bytes"`` -> ``"3.2 MB"``; other units print as ``"12 hosts"``."""
    if unit == "bytes":
        size = float(value)
        for suffix in ("B", "KB", "MB", "GB"):
            if size < 1024 or suffix == "GB":
                return f"{size:.0f} {suffix}" if suffix == "B" else f"{size:.1f} {suffix}"
            size /= 1024
    count = int(value)
    return f"{count} {unit}".rstrip()


class _CountColumn(ProgressColumn):
    """``12/40 hosts`` when the total is known, ``12 hosts`` while it is not."""

    def render(self, task: Task) -> Text:
        unit = task.fields.get("unit", "")
        if task.total is None:
            return Text(human_count(task.completed, unit))
        if unit == "bytes":
            return Text(f"{human_count(task.completed, unit)} / {human_count(task.total, unit)}")
        return Text(f"{int(task.completed)}/{int(task.total)} {unit}".rstrip())


class ProgressPrinter:
    """Subscribes to an ``EventBus`` and shows the run's progress on stderr."""

    def __init__(
        self,
        mode: ProgressMode = ProgressMode.AUTO,
        *,
        verbose: bool = False,
        show_findings: bool = False,
        no_color: bool = False,
        plain_interval: float = 2.0,
        timestamps: bool = True,
        stream: TextIO | None = None,
        is_tty: bool | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.stream = stream if stream is not None else sys.stderr
        tty = self.stream.isatty() if is_tty is None else is_tty
        if mode is ProgressMode.AUTO:
            mode = ProgressMode.BAR if tty else ProgressMode.PLAIN
        self.mode = mode
        self.verbose = verbose
        self.show_findings = show_findings or verbose
        self.plain_interval = plain_interval
        self.timestamps = timestamps
        self._clock = clock
        self._started = clock()
        self._normaliser = Normaliser(MAX_TEXT)
        self._console = RichConsole(
            file=self.stream,
            no_color=no_color or mode is ProgressMode.PLAIN,
            markup=False,
            emoji=False,
            highlight=False,
            force_terminal=tty if mode is ProgressMode.BAR else False,
            soft_wrap=mode is ProgressMode.PLAIN,
        )
        self._bars: Progress | None = None
        self._run_task: TaskID | None = None
        self._tasks: dict[str, TaskID] = {}
        self._last_line: dict[str, float] = {}
        # Tasks whose final line was printed, with the counts it showed, so a repeated "done"
        # event for the same count (reached its total, then closed) prints nothing new.
        self._finished: dict[str, tuple[int, int | None]] = {}
        self._log_handler: logging.Handler | None = None
        self._log_level: int | None = None

    # -- construction ---------------------------------------------------------------------

    @classmethod
    def from_settings(
        cls,
        settings: Settings | None,
        *,
        mode: ProgressMode | str | None = None,
        verbose: bool = False,
        quiet: bool = False,
        no_color: bool = False,
        stream: TextIO | None = None,
    ) -> ProgressPrinter:
        """Flags beat settings: ``--quiet`` means off, ``--progress`` picks the mode, ``-v`` adds detail."""
        conf = getattr(settings, "progress", None)
        if mode is not None:
            chosen = ProgressMode(mode.lower()) if isinstance(mode, str) else mode
        else:
            chosen = ProgressMode(getattr(conf, "mode", ProgressMode.AUTO))
        if quiet:
            chosen = ProgressMode.OFF
        return cls(
            chosen,
            verbose=verbose or bool(getattr(conf, "verbose", False)),
            show_findings=bool(getattr(conf, "show_findings", False)),
            no_color=no_color,
            plain_interval=float(getattr(conf, "plain_interval", 2.0)),
            timestamps=bool(getattr(conf, "timestamps", True)),
            stream=stream,
        )

    @property
    def enabled(self) -> bool:
        return self.mode is not ProgressMode.OFF

    # -- lifecycle ------------------------------------------------------------------------

    def start(self) -> None:
        """Begin drawing (bars) and, with ``--verbose``, route GVA's log messages to stderr."""
        if not self.enabled:
            return
        self._started = self._clock()
        gva_log = logging.getLogger("gva")
        # One console handler at a time: a second printer (a nested run) must not print every
        # log line twice.
        already = any(isinstance(h, _ConsoleLogHandler) for h in gva_log.handlers)
        if self.verbose and self._log_handler is None and not already:
            self._log_handler = _ConsoleLogHandler(self)
            gva_log.addHandler(self._log_handler)
            if gva_log.level == logging.NOTSET or gva_log.level > logging.INFO:
                self._log_level = gva_log.level
                gva_log.setLevel(logging.INFO)
        if self.mode is ProgressMode.BAR and self._bars is None:
            self._bars = Progress(
                SpinnerColumn(),
                TextColumn("{task.description}", markup=False),
                BarColumn(bar_width=24),
                _CountColumn(),
                TimeElapsedColumn(),
                console=self._console,
                transient=True,
                redirect_stdout=False,
                redirect_stderr=False,
            )
            self._bars.start()
            self._run_task = self._bars.add_task("starting", total=None, unit="")

    def stop(self) -> None:
        if self._bars is not None:
            self._bars.stop()
            self._bars = None
            self._run_task = None
            self._tasks.clear()
        if self._log_handler is not None:
            gva_log = logging.getLogger("gva")
            gva_log.removeHandler(self._log_handler)
            self._log_handler = None
            # Put the level back, so one verbose command does not leave INFO logging switched on.
            if self._log_level is not None:
                gva_log.setLevel(self._log_level)
                self._log_level = None

    def __enter__(self) -> ProgressPrinter:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()

    @contextmanager
    def watch(self, bus: EventBus) -> Iterator[ProgressPrinter]:
        """Subscribe to ``bus`` and draw until the block ends."""
        unsubscribe = bus.subscribe(self) if self.enabled else None
        self.start()
        try:
            yield self
        finally:
            self.stop()
            if unsubscribe is not None:
                unsubscribe()

    # -- output ---------------------------------------------------------------------------

    def _clean(self, value: object) -> str:
        return self._normaliser.normalise(str(value)).text.replace("\n", " ").replace("\r", " ")

    def _prefix(self) -> str:
        if not self.timestamps:
            return ""
        return f"[{self._clock() - self._started:7.1f}s] "

    def line(self, text: str, style: str = "") -> None:
        """Print one finished line above any live bars."""
        if not self.enabled:
            return
        self._console.print(Text(self._prefix() + self._clean(text), style=style), soft_wrap=True)

    def __call__(self, event: RunEvent) -> None:
        """``EventBus`` subscriber."""
        if not self.enabled:
            return
        handler = getattr(self, f"_on_{event.kind}", None)
        if handler is not None:
            handler(event)

    @staticmethod
    def _who(event: RunEvent) -> str:
        parts = [part for part in (event.step_id, event.provider) if part]
        return f"[{'/'.join(parts)}] " if parts else ""

    def _on_run_started(self, event: RunEvent) -> None:
        if event.step_id is None:
            self.line(f"started {event.message}".strip(), "bold")
        self._describe_run(event.message)

    def _on_step_started(self, event: RunEvent) -> None:
        self.line(f"step {event.step_id or '?'} started ({event.message})", "bold")
        self._describe_run(f"step {event.step_id}: {event.message}")

    def _on_stage(self, event: RunEvent) -> None:
        if not event.message:
            return
        self.line(f"{self._who(event)}{event.message}", "cyan")
        self._describe_run(f"{self._who(event)}{event.message}")

    def _on_warning(self, event: RunEvent) -> None:
        self.line(f"warning: {self._who(event)}{event.message}", "yellow")

    def _on_error(self, event: RunEvent) -> None:
        self.line(f"error: {self._who(event)}{event.message}", "bold red")

    def _on_provider_done(self, event: RunEvent) -> None:
        ok = event.data.get("ok", True)
        self.line(f"{event.provider or 'provider'}: {event.message}", "green" if ok else "red")

    def _on_finding(self, event: RunEvent) -> None:
        if not self.show_findings:
            return
        finding: dict[str, Any] = event.data.get("finding") or {}
        severity = str(finding.get("severity", "")).upper()
        subject = finding.get("subject", "")
        self.line(f"finding {severity} {subject}: {event.message}".replace("  ", " "), "magenta")

    def _on_run_finished(self, event: RunEvent) -> None:
        if event.step_id is not None:
            return
        elapsed = self._clock() - self._started
        self.line(f"finished {event.message} in {elapsed:.1f}s".replace("  ", " "), "bold")

    def _on_progress(self, event: RunEvent) -> None:
        data = event.data
        task = str(data.get("task") or "progress")
        key = f"{event.step_id or ''}/{event.provider or ''}/{task}"
        current = int(data.get("current") or 0)
        total = data.get("total")
        # The unit is drawn by the count column, outside line(), so it is cleaned here.
        unit = self._clean(data.get("unit") or "")[:24]
        item = data.get("item")
        done = bool(data.get("done"))
        label = f"{self._who(event)}{task}"
        size = int(total) if isinstance(total, int | float) and not isinstance(total, bool) else None
        if done:
            if self._finished.get(key) == (current, size) and not event.message:
                return
            self._finished[key] = (current, size)
        else:
            self._finished.pop(key, None)
        if self._bars is not None:
            self._draw_bar(key, label, current, size, unit, item, done, event.message)
            return
        self._plain_progress(key, label, current, size, unit, item, done, event.message)

    def _describe_run(self, text: str) -> None:
        if self._bars is not None and self._run_task is not None:
            self._bars.update(self._run_task, description=self._clean(text)[:80])

    def _draw_bar(
        self,
        key: str,
        label: str,
        current: int,
        size: int | None,
        unit: str,
        item: object,
        done: bool,
        message: str,
    ) -> None:
        if self._bars is None:
            return
        description = self._clean(label + (f" {item}" if item else ""))[:80]
        task_id = self._tasks.get(key)
        if task_id is None:
            task_id = self._bars.add_task(description, total=size, completed=current, unit=unit)
            self._tasks[key] = task_id
        else:
            self._bars.update(task_id, description=description, total=size, completed=current, unit=unit)
        if self.verbose and item and not done:
            self.line(f"{label}: {item}", "dim")
        if done:
            self._bars.remove_task(task_id)
            del self._tasks[key]
            self.line(self._summary(label, current, size, unit, message), "green")

    def _plain_progress(
        self,
        key: str,
        label: str,
        current: int,
        size: int | None,
        unit: str,
        item: object,
        done: bool,
        message: str,
    ) -> None:
        now = self._clock()
        last = self._last_line.get(key)
        due = last is None or self.verbose or now - last >= self.plain_interval
        if not done and not due:
            return
        self._last_line[key] = now
        if done:
            self._last_line.pop(key, None)
            self.line(self._summary(label, current, size, unit, message))
            return
        counts = human_count(current, unit)
        if size:
            counts = f"{human_count(current, unit)} of {human_count(size, unit)} ({min(current / size, 1.0):.0%})"
        detail = f" {item}" if item else ""
        note = f" {message}" if message else ""
        self.line(f"{label}: {counts}{detail}{note}")

    @staticmethod
    def _summary(label: str, current: int, total: int | None, unit: str, message: str) -> str:
        counts = human_count(current, unit)
        if total and current < total:
            counts = f"{human_count(current, unit)} of {human_count(total, unit)}"
        return f"{label}: done, {counts}" + (f" ({message})" if message else "")


class _ConsoleLogHandler(logging.Handler):
    """Sends GVA's log records through the printer, so they sit above the bars and stay clean."""

    def __init__(self, printer: ProgressPrinter) -> None:
        super().__init__(logging.INFO)
        self.printer = printer

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.printer.line(f"{record.levelname.lower()} {record.name}: {record.getMessage()}", "dim")
        except RECOVERABLE_ERRORS:  # a log line must never break the run
            self.handleError(record)
