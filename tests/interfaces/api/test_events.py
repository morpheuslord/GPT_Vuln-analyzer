"""EventHub: replay, live delivery, caps and cleanup."""

from __future__ import annotations

import asyncio

from gva.core.run import EventBus, RunEvent
from gva.interfaces.api.events import EventHub


def ev(kind: str = "stage", msg: str = "", step_id: str | None = None) -> RunEvent:
    return RunEvent(run_id="r", kind=kind, message=msg, step_id=step_id)  # type: ignore[arg-type]


async def collect(hub: EventHub, after: int = 0) -> list[tuple[int, str, int]]:
    return [(seq, e.message, missed) async for seq, e, missed in hub.stream(after)]


async def test_replay_then_live() -> None:
    hub = EventHub()
    hub.publish(ev(msg="a"))
    task = asyncio.create_task(collect(hub))
    await asyncio.sleep(0)
    hub.publish(ev(msg="b"))
    hub.publish(ev("run_finished", "c"))
    assert await asyncio.wait_for(task, 1) == [(1, "a", 0), (2, "b", 0), (3, "c", 0)]


async def test_late_subscriber_gets_history_and_stream_ends() -> None:
    hub = EventHub()
    hub.publish(ev(msg="a"))
    hub.publish(ev("run_finished"))
    assert [s for s, _, _ in await collect(hub)] == [1, 2]
    assert [s for s, _, _ in await collect(hub, after=1)] == [2]


async def test_events_after_finish_are_ignored() -> None:
    hub = EventHub()
    hub.publish(ev("run_finished"))
    hub.publish(ev(msg="late"))
    assert hub.last_seq == 1


async def test_close_ends_stream_without_run_finished() -> None:
    hub = EventHub()
    task = asyncio.create_task(collect(hub))
    await asyncio.sleep(0)
    hub.close()
    assert await asyncio.wait_for(task, 1) == []


async def test_buffer_cap_drops_oldest_and_reports_gap() -> None:
    hub = EventHub(capacity=3)
    for i in range(10):
        hub.publish(ev(msg=str(i)))
    hub.close()
    got = await collect(hub)
    assert [s for s, _, _ in got] == [8, 9, 10]
    assert got[0][2] == 7 and got[1][2] == 0


async def test_slow_reader_never_blocks_publisher() -> None:
    hub = EventHub(capacity=5)
    stream = hub.stream()
    for i in range(1000):
        hub.publish(ev(msg=str(i)))
    first = await anext(stream)
    assert first[2] > 0
    await stream.aclose()


async def test_cancelled_reader_leaves_no_trace() -> None:
    hub = EventHub()
    task = asyncio.create_task(collect(hub))
    await asyncio.sleep(0)
    task.cancel()
    hub.publish(ev())
    assert hub.last_seq == 1


async def test_attach_receives_bus_events_and_close_unsubscribes() -> None:
    bus, hub = EventBus(), EventHub()
    hub.attach(bus)
    await bus.publish(ev(msg="x"))
    assert hub.last_seq == 1
    hub.close()
    assert bus._subscribers == []


async def test_bus_run_finished_is_held_back_until_the_api_publishes_its_own() -> None:
    bus, hub = EventBus(), EventHub()
    hub.attach(bus)
    await bus.publish(ev(msg="work"))
    await bus.publish(ev("run_finished", "from the runner"))
    assert not hub.closed and hub.last_seq == 1
    await bus.publish(ev(msg="still open"))
    hub.publish(ev("run_finished", "settled"))
    got = await collect(hub)
    assert [m for _, m, _ in got] == ["work", "still open", "settled"]
    assert bus._subscribers == []


async def test_step_level_run_finished_does_not_end_the_stream() -> None:
    bus, hub = EventBus(), EventHub()
    hub.attach(bus)
    await bus.publish(ev("run_finished", "step a done", step_id="a"))
    assert not hub.closed and hub.last_seq == 1
    hub.publish(ev("run_finished", step_id="b"))
    assert not hub.closed


async def test_hostile_event_flood_stays_bounded() -> None:
    hub = EventHub(capacity=10)
    for i in range(50_000):
        hub.publish(ev(msg="x" * (i % 7)))
    hub.close()
    got = await collect(hub)
    assert len(got) == 10 and got[0][2] == 49_990


async def test_after_beyond_last_seq_yields_nothing_once_closed() -> None:
    hub = EventHub()
    hub.publish(ev("run_finished"))
    assert await collect(hub, after=999) == []
    assert await collect(hub, after=-5) != []
