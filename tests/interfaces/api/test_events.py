"""EventHub: replay, live delivery, caps and cleanup."""

from __future__ import annotations

import asyncio

from gva.core.run import RunEvent
from gva.interfaces.api.events import EventHub
from tests.interfaces.api.conftest import FakeBus


def ev(kind: str = "stage", msg: str = "") -> RunEvent:
    return RunEvent(run_id="r", kind=kind, message=msg)  # type: ignore[arg-type]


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
    bus, hub = FakeBus(), EventHub()
    hub.attach(bus)
    await bus.publish(ev(msg="x"))
    assert hub.last_seq == 1
    hub.close()
    assert bus._subscribers == []


async def test_after_beyond_last_seq_yields_nothing_once_closed() -> None:
    hub = EventHub()
    hub.publish(ev("run_finished"))
    assert await collect(hub, after=999) == []
    assert await collect(hub, after=-5) != []
