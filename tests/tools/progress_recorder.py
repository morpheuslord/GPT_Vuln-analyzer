"""Records the stage, progress and warning events a tool publishes, for progress tests."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from gva.core.progress import ProgressReporter
from gva.core.run import EventBus, RunEvent


class ProgressRecorder:
    """An ``EventBus`` with one subscriber that keeps every event, and an unthrottled reporter on it."""

    def __init__(self, bus: EventBus | None = None, run_id: str = "run-test") -> None:
        self.bus = bus or EventBus()
        self.events: list[RunEvent] = []
        self.bus.subscribe(self.events.append)
        self.reporter = ProgressReporter(self.bus, run_id, min_interval=0.0)

    def ctx(self, **attrs: Any) -> SimpleNamespace:
        """A stand-in ``RunContext`` with this recorder's reporter and any other attributes given."""
        return SimpleNamespace(run_id=self.reporter.run_id, progress=self.reporter, **attrs)

    def stages(self) -> list[str]:
        return [e.message for e in self.events if e.kind == "stage"]

    def warnings(self) -> list[str]:
        return [e.message for e in self.events if e.kind == "warning"]

    def updates(self, task: str) -> list[dict[str, Any]]:
        return [e.data for e in self.events if e.kind == "progress" and e.data["task"] == task]

    def final(self, task: str) -> dict[str, Any]:
        """The last progress event of ``task``; it must be marked done."""
        updates = self.updates(task)
        assert updates, f"no progress events for {task!r}; tasks seen: {self.tasks()}"
        last = updates[-1]
        assert last["done"], f"{task!r} never finished: {last}"
        return last

    def events_message(self, task: str) -> str:
        """The message on the last progress event of ``task`` (its summary when it finished)."""
        return [e for e in self.events if e.kind == "progress" and e.data["task"] == task][-1].message

    def tasks(self) -> set[str]:
        return {e.data["task"] for e in self.events if e.kind == "progress"}

    def items(self, task: str) -> list[str]:
        return [u["item"] for u in self.updates(task) if u["item"]]

    def text(self) -> str:
        """Every message and item, joined, to check that no secret was shown."""
        parts = [e.message for e in self.events]
        parts += [str(e.data.get("item") or "") for e in self.events if e.kind == "progress"]
        return "\n".join(parts)


def null_ctx(**attrs: Any) -> SimpleNamespace:
    """A stand-in ``RunContext`` whose reporter has no bus, for tests that do not look at progress."""
    return SimpleNamespace(run_id="run-test", progress=ProgressReporter(None, "run-test"), **attrs)
