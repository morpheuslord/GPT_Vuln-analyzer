"""Records the stage, progress and warning events a tool publishes, for the tool progress tests."""

from __future__ import annotations

from typing import Any

from gva.core.progress import ProgressReporter
from gva.core.run import EventBus, RunEvent


class ProgressRecorder:
    """An ``EventBus`` with one subscriber that keeps every event, and an unthrottled reporter on it."""

    def __init__(self, bus: EventBus | None = None) -> None:
        self.bus = bus or EventBus()
        self.events: list[RunEvent] = []
        self.bus.subscribe(self.events.append)
        self.reporter = ProgressReporter(self.bus, "test", min_interval=0)

    def stages(self) -> list[str]:
        return [e.message for e in self.events if e.kind == "stage"]

    def warnings(self) -> list[str]:
        return [e.message for e in self.events if e.kind == "warning"]

    def updates(self, task: str) -> list[dict[str, Any]]:
        return [e.data for e in self.events if e.kind == "progress" and e.data["task"] == task]

    def tasks(self) -> set[str]:
        return {e.data["task"] for e in self.events if e.kind == "progress"}

    def final(self, task: str) -> dict[str, Any]:
        """The last event of ``task``, which must say the task is done."""
        updates = self.updates(task)
        assert updates, f"no progress events for {task!r}; saw {sorted(self.tasks())}"
        assert updates[-1]["done"], f"{task!r} never finished: {updates[-1]}"
        return updates[-1]

    def items(self, task: str) -> list[str]:
        return [u["item"] for u in self.updates(task) if u["item"]]
