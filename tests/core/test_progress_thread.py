"""ThreadProgress: progress from a worker thread reaches the run's bus in order, throttled."""

from __future__ import annotations

import pytest

from gva.core.progress import ProgressReporter
from gva.core.progress_thread import ThreadProgress
from gva.core.run import EventBus, RunEvent


def recorder(interval: float = 0.0) -> tuple[ProgressReporter, list[RunEvent]]:
    bus = EventBus()
    events: list[RunEvent] = []
    bus.subscribe(events.append)
    return ProgressReporter(bus, "r", min_interval=interval), events


async def test_events_from_the_worker_arrive_in_order() -> None:
    reporter, events = recorder()
    progress = ThreadProgress(reporter)

    def work() -> int:
        progress.stage("reading", file="a.log")
        with progress.task("lines", 3, "lines") as task:
            for n in range(3):
                task.advance(item=f"line {n + 1}")
        progress.warning("one line was odd")
        return 42

    assert await progress.run(work) == 42
    kinds = [(e.kind, e.message) for e in events]
    assert kinds[0] == ("stage", "reading") and kinds[-1] == ("warning", "one line was odd")
    counts = [e.data["current"] for e in events if e.kind == "progress"]
    assert counts == [0, 1, 2, 3, 3]
    assert events[-2].data["done"] and events[-2].data["total"] == 3


async def test_worker_side_throttle_keeps_first_and_last() -> None:
    reporter, events = recorder(interval=60.0)
    progress = ThreadProgress(reporter)

    def work() -> None:
        with progress.task("records", None, "records") as task:
            for _ in range(10_000):
                task.advance()

    await progress.run(work)
    updates = [e.data for e in events if e.kind == "progress"]
    assert updates[0]["current"] == 0 and updates[-1] == {**updates[-1], "current": 10_000, "done": True}
    assert len(updates) <= 3


async def test_failed_task_reports_stopped_and_error_propagates() -> None:
    reporter, events = recorder()
    progress = ThreadProgress(reporter)

    def work() -> None:
        with progress.task("files", 2, "files") as task:
            task.advance()
            raise ValueError("boom")

    with pytest.raises(ValueError, match="boom"):
        await progress.run(work)
    last = [e for e in events if e.kind == "progress"][-1]
    assert last.data["done"] and last.data["current"] == 1 and last.message == "stopped"


async def test_without_a_bus_everything_is_a_no_op() -> None:
    progress = ThreadProgress(ProgressReporter(None, "r"))
    assert not progress.enabled

    def work() -> str:
        progress.stage("x")
        with progress.task("t", 1) as task:
            task.advance()
        return "ok"

    assert await progress.run(work) == "ok"
    # Calls outside run() (no loop attached) are ignored too.
    ThreadProgress(recorder()[0]).stage("ignored")
