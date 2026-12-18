"""ProgressReporter and ProgressTask: throttling, final counts, percent, tagging and the task block."""

from __future__ import annotations

from typing import Any

import pytest

from gva.core.progress import MAX_ITEM, ProgressReporter
from gva.core.run import EventBus, RunContext, RunEvent
from gva.settings import Settings


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now

    def tick(self, seconds: float) -> None:
        self.now += seconds


class Recorder:
    def __init__(self, bus: EventBus) -> None:
        self.events: list[RunEvent] = []
        bus.subscribe(self.events.append)

    def progress(self) -> list[dict[str, Any]]:
        return [e.data for e in self.events if e.kind == "progress"]


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def bus() -> EventBus:
    return EventBus()


def make(bus: EventBus | None, clock: FakeClock, interval: float = 1.0) -> ProgressReporter:
    return ProgressReporter(bus, "run-1", min_interval=interval, clock=clock)


async def test_reporter_without_bus_is_a_no_op(clock: FakeClock) -> None:
    reporter = make(None, clock)
    assert reporter.enabled is False
    await reporter.stage("resolving")
    await reporter.warning("skipped")
    await reporter.update("hosts", current=1, total=2)
    async with reporter.task("hosts", 2, "hosts") as task:
        await task.advance()
    assert task.current == 1
    assert task.finished is True


async def test_stage_and_warning_events(bus: EventBus, clock: FakeClock) -> None:
    rec = Recorder(bus)
    reporter = make(bus, clock)
    await reporter.stage("resolving example.com", stage="D", host="example.com")
    await reporter.warning("feed skipped")
    assert [(e.kind, e.message) for e in rec.events] == [
        ("stage", "resolving example.com"),
        ("warning", "feed skipped"),
    ]
    assert rec.events[0].data == {"stage": "D", "host": "example.com"}
    assert all(e.run_id == "run-1" for e in rec.events)


async def test_throttle_drops_fast_updates_but_keeps_first_and_final(bus: EventBus, clock: FakeClock) -> None:
    rec = Recorder(bus)
    reporter = make(bus, clock, interval=1.0)
    await reporter.update("hosts", current=0, total=10)  # first: always sent
    for n in range(1, 5):
        clock.tick(0.1)
        await reporter.update("hosts", current=n, total=10)  # within the interval: dropped
    clock.tick(1.0)
    await reporter.update("hosts", current=5, total=10)  # interval passed: sent
    clock.tick(0.1)
    await reporter.update("hosts", current=10, total=10)  # reached total: always sent
    assert [d["current"] for d in rec.progress()] == [0, 5, 10]
    assert [d["done"] for d in rec.progress()] == [False, False, True]


async def test_throttle_is_per_task(bus: EventBus, clock: FakeClock) -> None:
    rec = Recorder(bus)
    reporter = make(bus, clock, interval=1.0)
    await reporter.update("hosts", current=1)
    await reporter.update("pages", current=1)
    await reporter.update("hosts", current=2)
    assert [(d["task"], d["current"]) for d in rec.progress()] == [("hosts", 1), ("pages", 1)]


async def test_done_always_sent_even_inside_interval(bus: EventBus, clock: FakeClock) -> None:
    rec = Recorder(bus)
    reporter = make(bus, clock, interval=10.0)
    await reporter.update("records", current=1)
    await reporter.update("records", current=7, done=True)
    sent = rec.progress()
    assert [d["current"] for d in sent] == [1, 7]
    assert sent[-1]["done"] is True
    assert sent[-1]["total"] is None
    assert sent[-1]["percent"] == 100.0


async def test_task_name_reused_after_finish_starts_fresh(bus: EventBus, clock: FakeClock) -> None:
    rec = Recorder(bus)
    reporter = make(bus, clock, interval=10.0)
    await reporter.update("hosts", current=1, total=1)
    await reporter.update("hosts", current=0, total=3)  # a new round: not throttled by the old one
    assert [d["current"] for d in rec.progress()] == [1, 0]


async def test_zero_interval_sends_everything(bus: EventBus, clock: FakeClock) -> None:
    rec = Recorder(bus)
    reporter = make(bus, clock, interval=0.0)
    for n in range(5):
        await reporter.update("hosts", current=n, total=100)
    assert len(rec.progress()) == 5


@pytest.mark.parametrize(
    ("current", "total", "done", "percent"),
    [
        (0, 10, False, 0.0),
        (1, 3, False, 33.3),
        (5, 10, False, 50.0),
        (12, 10, False, 100.0),  # past the total: capped
        (3, None, False, None),  # unknown size
        (3, None, True, 100.0),
        (0, 0, False, 100.0),  # empty task is finished at once
        (4, 10, True, 40.0),  # stopped early: shows how far it got
    ],
)
async def test_percent(
    bus: EventBus, clock: FakeClock, current: int, total: int | None, done: bool, percent: float | None
) -> None:
    rec = Recorder(bus)
    await make(bus, clock).update("t", current=current, total=total, done=done)
    assert rec.progress()[0]["percent"] == percent


async def test_event_data_shape_and_item_cap(bus: EventBus, clock: FakeClock) -> None:
    rec = Recorder(bus)
    await make(bus, clock).update("objects", current=2, total=4, unit="objects", item="k" * 500, message="listing")
    event = next(e for e in rec.events if e.kind == "progress")
    assert event.message == "listing"
    assert set(event.data) == {"task", "current", "total", "unit", "item", "done", "percent"}
    assert event.data["item"] == "k" * MAX_ITEM
    assert event.data["unit"] == "objects"


async def test_child_tags_step_and_provider_and_keeps_parent(bus: EventBus, clock: FakeClock) -> None:
    rec = Recorder(bus)
    parent = make(bus, clock, interval=3.0)
    child = parent.child(step_id="s1")
    grandchild = child.child(provider="openai")
    await parent.stage("parent")
    await child.stage("child")
    await grandchild.stage("grandchild")
    assert [(e.step_id, e.provider) for e in rec.events] == [(None, None), ("s1", None), ("s1", "openai")]
    assert grandchild.min_interval == 3.0
    assert grandchild.run_id == "run-1"
    # Children throttle on their own: the parent's task does not hold back the child's.
    await parent.update("hosts", current=1)
    await child.update("hosts", current=1)
    assert len(rec.progress()) == 2


async def test_task_context_manager_counts_and_finishes_once(bus: EventBus, clock: FakeClock) -> None:
    rec = Recorder(bus)
    reporter = make(bus, clock, interval=0.0)
    async with reporter.task("hosts", 3, "hosts") as task:
        await task.advance(item="a.test")
        await task.advance(item="b.test")
        await task.advance(item="c.test")
    sent = rec.progress()
    assert [d["current"] for d in sent] == [0, 1, 2, 3]
    # Reaching the total was the final event; leaving the block does not send a second one.
    assert [d["done"] for d in sent] == [False, False, False, True]
    assert sent[1]["item"] == "a.test"
    assert all(d["unit"] == "hosts" for d in sent)


async def test_task_done_with_message_after_total_is_sent(bus: EventBus, clock: FakeClock) -> None:
    rec = Recorder(bus)
    task = make(bus, clock, interval=0.0).task("records", 1)
    await task.advance()
    await task.done("1 stored")
    await task.done("again")  # done() reports once
    sent = rec.progress()
    assert [(d["current"], d["done"]) for d in sent] == [(1, True), (1, True)]
    assert rec.events[-1].message == "1 stored"


async def test_task_unknown_total_finishes_on_exit(bus: EventBus, clock: FakeClock) -> None:
    rec = Recorder(bus)
    async with make(bus, clock, interval=0.0).task("pages") as task:
        await task.advance(5)
        await task.set_total(5)
    sent = rec.progress()
    assert [(d["current"], d["total"], d["done"]) for d in sent] == [(0, None, False), (5, None, False), (5, 5, True)]


async def test_task_context_manager_on_exception_reports_stopped(bus: EventBus, clock: FakeClock) -> None:
    rec = Recorder(bus)
    reporter = make(bus, clock, interval=0.0)
    with pytest.raises(RuntimeError, match="boom"):
        async with reporter.task("hosts", 10, "hosts") as task:
            await task.advance()
            raise RuntimeError("boom")
    final = rec.events[-1]
    assert final.kind == "progress"
    assert final.message == "stopped"
    assert final.data["done"] is True
    assert final.data["current"] == 1
    assert final.data["percent"] == 10.0
    assert task.finished is True


async def test_task_exception_after_total_sends_no_second_final(bus: EventBus, clock: FakeClock) -> None:
    rec = Recorder(bus)
    with pytest.raises(ValueError):
        async with make(bus, clock, interval=0.0).task("hosts", 1) as task:
            await task.advance()
            raise ValueError("late")
    assert [d["done"] for d in rec.progress()] == [False, True]


async def test_task_exception_is_not_hidden_by_a_failing_bus(clock: FakeClock) -> None:
    class BrokenBus:
        async def publish(self, event: RunEvent) -> None:
            if event.data.get("done"):
                raise OSError("stream closed")

    reporter = ProgressReporter(BrokenBus(), "run-1", min_interval=0.0, clock=clock)  # type: ignore[arg-type]
    with pytest.raises(RuntimeError, match="original"):
        async with reporter.task("hosts", 3):
            raise RuntimeError("original")


async def test_set_moves_the_count(bus: EventBus, clock: FakeClock) -> None:
    rec = Recorder(bus)
    task = make(bus, clock, interval=0.0).task("bytes", 1000, "bytes")
    await task.set(250, item="nvd.json")
    await task.set(1000)
    assert [(d["current"], d["percent"], d["done"]) for d in rec.progress()] == [
        (250, 25.0, False),
        (1000, 100.0, True),
    ]


async def test_run_context_progress_uses_settings_interval(bus: EventBus) -> None:
    settings = Settings(progress={"event_interval": 0.75})  # type: ignore[arg-type]
    ctx = RunContext(
        run_id="r1",
        settings=settings,
        guard=None,
        llm_mode=None,
        providers=[],
        events=bus,  # type: ignore[arg-type]
    )
    reporter = ctx.progress
    assert reporter is ctx.progress  # one reporter per run
    assert reporter.min_interval == 0.75
    assert reporter.bus is bus
    assert reporter.run_id == "r1"


async def test_run_context_progress_tolerates_settings_stand_in(bus: EventBus) -> None:
    ctx = RunContext(
        run_id="r1",
        settings=object(),
        guard=None,
        llm_mode=None,
        providers=[],
        events=bus,  # type: ignore[arg-type]
    )
    assert ctx.progress.min_interval == 0.2
