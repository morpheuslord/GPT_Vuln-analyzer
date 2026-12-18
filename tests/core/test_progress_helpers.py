"""``progress_of`` and ``heartbeat``, the two helpers tools use to report progress."""

import asyncio
from types import SimpleNamespace

from gva.core.progress import ProgressReporter, heartbeat, progress_of
from gva.core.run import EventBus, RunContext
from gva.settings import LLMMode
from tests.tools.progress_recorder import ProgressRecorder


def test_progress_of_a_run_context_is_its_reporter():
    ctx = RunContext(
        run_id="r",
        settings=None,
        guard=None,
        llm_mode=LLMMode.OFF,
        providers=[],
        events=EventBus(),  # type: ignore[arg-type]
    )
    assert progress_of(ctx) is ctx.progress and progress_of(ctx).enabled


def test_progress_of_a_stand_in_context_is_silent():
    reporter = progress_of(SimpleNamespace(guard=None))
    assert isinstance(reporter, ProgressReporter) and not reporter.enabled
    assert not progress_of(SimpleNamespace(progress="not a reporter")).enabled


async def test_heartbeat_reports_elapsed_time_while_waiting():
    recorder = ProgressRecorder()
    task = recorder.reporter.task("scan", total=1, unit="scans")
    async with heartbeat(task, interval=0.01):
        await asyncio.sleep(0.05)
    beats = [e for e in recorder.events if e.kind == "progress"]
    assert beats and all(e.data["current"] == 0 and not e.data["done"] for e in beats)
    assert all(e.message.endswith("s elapsed") for e in beats)


async def test_heartbeat_stops_once_the_task_is_complete_and_is_silent_without_a_bus():
    recorder = ProgressRecorder()
    task = recorder.reporter.task("scan", total=1, unit="scans")
    await task.advance()
    async with heartbeat(task, interval=0.01):
        await asyncio.sleep(0.03)
    assert len(recorder.events) == 1
    silent = ProgressReporter(None, "").task("scan", total=1)
    async with heartbeat(silent, interval=0.01):
        await asyncio.sleep(0.02)
