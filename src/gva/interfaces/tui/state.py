"""Folds a stream of ``RunEvent``s into what the progress view draws.

No widgets in here: the state is a plain object, so it can be tested without a terminal.
Messages and provider names are kept raw; the views sanitise them when drawing.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any, ClassVar

from gva.core.run import RunEvent


class CellStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    SKIPPED = "skipped"


@dataclass
class TaskProgress:
    """One task that reports counts (hosts probed, bytes downloaded, LLM batches sent).

    ``total`` and ``percent`` are ``None`` while the size is not known; the view then shows a
    spinner instead of a bar. Strings are raw; the view sanitises them when drawing.
    """

    key: str
    task: str
    who: str = ""
    current: int = 0
    total: int | None = None
    unit: str = ""
    item: str | None = None
    message: str = ""
    done: bool = False

    @property
    def label(self) -> str:
        return f"{self.who} {self.task}".strip()

    @property
    def percent(self) -> float | None:
        if not self.total:
            return 100.0 if self.done else None
        return min(self.current / self.total, 1.0) * 100


class RunState:
    """Stage by provider progress for one run, plus its warnings, errors and finding count."""

    STAGES: ClassVar[tuple[str, ...]] = ("D", "Q", "B", "R", "V", "A", "O")
    RULES_ROW: ClassVar[str] = "rules"
    MAX_NOTES: ClassVar[int] = 500
    # More rows than this cannot be read on a screen anyway; later names share one row.
    MAX_ROWS: ClassVar[int] = 24
    OVERFLOW_ROW: ClassVar[str] = "other providers"
    # Tasks are bounded too: a tool that opens a task per host must not grow memory forever.
    MAX_TASKS: ClassVar[int] = 64
    MAX_FINISHED: ClassVar[int] = 200

    def __init__(self, run_id: str | None = None) -> None:
        self.run_id = run_id
        self.cells: dict[tuple[str, str], CellStatus] = {}
        self.rows: list[str] = []
        self.notes: list[tuple[str, str]] = []  # (kind, message), newest last
        self.dropped_notes = 0
        self.steps: list[str] = []
        self.tasks: dict[str, TaskProgress] = {}  # running, in the order they started
        self.finished_tasks: list[TaskProgress] = []  # newest last
        self.dropped_tasks = 0
        self.activity = ""  # the latest stage message, pipeline letter or not
        self.findings = 0
        self.started = False
        self.finished = False
        self.exit_code: int | None = None

    def status(self, row: str, stage: str) -> CellStatus:
        return self.cells.get((row, stage), CellStatus.QUEUED)

    def apply(self, event: RunEvent) -> None:
        """Update the state from one event. Events for another run are ignored."""
        if self.run_id is None:
            self.run_id = event.run_id
        elif event.run_id != self.run_id:
            return
        handler = {
            "run_started": self._run_started,
            "step_started": self._step_started,
            "stage": self._stage,
            "progress": self._progress,
            "provider_done": self._provider_done,
            "finding": self._finding,
            "warning": self._note,
            "error": self._error,
            "run_finished": self._run_finished,
        }.get(event.kind)
        if handler is not None:
            handler(event)

    def _row_for(self, event: RunEvent) -> str:
        row = event.provider or self.RULES_ROW
        if row not in self.rows:
            if len(self.rows) >= self.MAX_ROWS - 1 and row != self.OVERFLOW_ROW:
                row = self.OVERFLOW_ROW
            if row not in self.rows:
                self.rows.append(row)
        return row

    def _run_started(self, event: RunEvent) -> None:
        self.started = True
        self._row_for(event)

    def _step_started(self, event: RunEvent) -> None:
        if event.step_id is not None and event.step_id not in self.steps:
            self.steps.append(event.step_id)

    def _stage(self, event: RunEvent) -> None:
        if event.message:
            self.activity = event.message
        stage = str(event.data.get("stage", "")).upper()
        if stage not in self.STAGES:
            return
        row = self._row_for(event)
        # A new stage means the row's previous running stage has finished.
        for other in self.STAGES:
            if other != stage and self.cells.get((row, other)) == CellStatus.RUNNING:
                self.cells[(row, other)] = CellStatus.DONE
        raw = str(event.data.get("status", "running")).lower()
        try:
            status = CellStatus(raw)
        except ValueError:
            status = CellStatus.RUNNING
        self.cells[(row, stage)] = status

    @staticmethod
    def as_int(value: Any) -> int | None:
        if isinstance(value, bool) or not isinstance(value, int | float):
            return None
        return max(int(value), 0)

    def _progress(self, event: RunEvent) -> None:
        data = event.data
        name = str(data.get("task") or "progress")
        who = "/".join(part for part in (event.step_id, event.provider) if part)
        key = f"{event.step_id or ''}/{event.provider or ''}/{name}"
        task = self.tasks.get(key)
        if task is None:
            if len(self.tasks) >= self.MAX_TASKS:
                self.dropped_tasks += 1
                return
            task = TaskProgress(key=key, task=name, who=who)
            self.tasks[key] = task
        task.current = self.as_int(data.get("current")) or 0
        task.total = self.as_int(data.get("total"))
        task.unit = str(data.get("unit") or "")
        item = data.get("item")
        task.item = str(item) if item else None
        task.message = event.message
        if data.get("done"):
            task.done = True
            self._retire(key)

    def _retire(self, key: str) -> None:
        task = self.tasks.pop(key, None)
        if task is None:
            return
        self.finished_tasks.append(task)
        if len(self.finished_tasks) > self.MAX_FINISHED:
            del self.finished_tasks[0]

    def _provider_done(self, event: RunEvent) -> None:
        row = self._row_for(event)
        failed = event.data.get("ok") is False
        for stage in self.STAGES:
            if self.cells.get((row, stage)) == CellStatus.RUNNING:
                self.cells[(row, stage)] = CellStatus.FAILED if failed else CellStatus.DONE
        if failed:
            self._note(event, kind="error")

    def _finding(self, _event: RunEvent) -> None:
        self.findings += 1

    def _error(self, event: RunEvent) -> None:
        row = self._row_for(event)
        for stage in self.STAGES:
            if self.cells.get((row, stage)) == CellStatus.RUNNING:
                self.cells[(row, stage)] = CellStatus.FAILED
        self._note(event, kind="error")

    def _note(self, event: RunEvent, kind: str | None = None) -> None:
        self.notes.append((kind or event.kind, event.message))
        if len(self.notes) > self.MAX_NOTES:
            del self.notes[0]
            self.dropped_notes += 1

    def _run_finished(self, event: RunEvent) -> None:
        # A step's end only closes that step's tasks; only the run's own run_finished (no step
        # ID) ends the run, as in the CLI and the API.
        if event.step_id is not None:
            self._close_tasks(f"{event.step_id}/")
            return
        self.finished = True
        code = event.data.get("exit_code")
        self.exit_code = code if isinstance(code, int) else None
        for key, status in list(self.cells.items()):
            if status == CellStatus.RUNNING:
                self.cells[key] = CellStatus.DONE
        # A task that never reported its end stopped with the run; do not leave its spinner going.
        self._close_tasks("")

    def _close_tasks(self, prefix: str) -> None:
        for task_key in [name for name in self.tasks if name.startswith(prefix)]:
            self.tasks[task_key].done = True
            self._retire(task_key)
