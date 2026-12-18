"""Live progress for every long-running path: tool collection, intel downloads, ingest, LLM work.

Progress travels as ``RunEvent``s on the run's ``EventBus``, so every interface sees the same
thing: the CLI draws bars or plain lines on stderr, the API streams the events as server-sent
events, and the TUI and web UI show them live.

Two kinds of event come out of here:

``stage``
    A named step started ("resolving example.com", "downloading nvd"). ``data`` carries any
    details, and ``data["stage"]`` holds a pipeline letter (D, Q, B, R, V, A, O) when the step
    is one of the hybrid pipeline's stages.
``progress``
    A count moved on a task. ``data`` is ``{"task", "current", "total", "unit", "item",
    "done", "percent"}``; ``total`` and ``percent`` are ``None`` when the size is not known
    yet, ``item`` names what is being worked on (a host, a feed, an object key).

``ProgressReporter`` throttles ``progress`` events per task (``Settings.progress.event_interval``)
so a loop over thousands of items cannot flood a stream. The first update, a finished task and
a task reaching its total always go out.

Messages and items are shown to people, so they must never hold secrets. Callers pass
host names, feed names, object keys and counts; the CLI strips control characters before
printing anything.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import AsyncIterator, Callable
from contextlib import suppress
from types import TracebackType
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from gva.core.run import EventBus

DEFAULT_EVENT_INTERVAL = 0.2
MAX_ITEM = 200


class ProgressReporter:
    """Publishes stage and progress events for one run (or one step of a workflow).

    A reporter without a bus is a no-op, so library code can always report and callers that
    do not care about progress pass nothing.
    """

    def __init__(
        self,
        bus: EventBus | None,
        run_id: str,
        *,
        step_id: str | None = None,
        provider: str | None = None,
        min_interval: float = DEFAULT_EVENT_INTERVAL,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.bus = bus
        self.run_id = run_id
        self.step_id = step_id
        self.provider = provider
        self.min_interval = max(min_interval, 0.0)
        self._clock = clock
        self._last: dict[str, float] = {}

    @property
    def enabled(self) -> bool:
        return self.bus is not None

    def child(self, *, step_id: str | None = None, provider: str | None = None) -> ProgressReporter:
        """A reporter on the same bus that tags its events with a step or provider."""
        return ProgressReporter(
            self.bus,
            self.run_id,
            step_id=step_id if step_id is not None else self.step_id,
            provider=provider if provider is not None else self.provider,
            min_interval=self.min_interval,
            clock=self._clock,
        )

    async def _send(self, kind: str, message: str, data: dict[str, Any]) -> None:
        if self.bus is None:
            return
        from gva.core.run import RunEvent

        await self.bus.publish(
            RunEvent(
                run_id=self.run_id,
                kind=kind,
                step_id=self.step_id,
                provider=self.provider,
                message=message,
                data=data,
            )
        )

    async def stage(self, message: str, **data: Any) -> None:
        """Announce that a named step started."""
        await self._send("stage", message, data)

    async def warning(self, message: str, **data: Any) -> None:
        """Something went wrong but the run carries on (a host timed out, a feed was skipped)."""
        await self._send("warning", message, data)

    async def update(
        self,
        task: str,
        *,
        current: int,
        total: int | None = None,
        unit: str = "",
        item: str | None = None,
        message: str = "",
        done: bool = False,
    ) -> None:
        """Report that ``task`` reached ``current`` of ``total`` (``None`` while unknown)."""
        if self.bus is None:
            return
        now = self._clock()
        finished = done or (total is not None and current >= total)
        last = self._last.get(task)
        if not finished and last is not None and now - last < self.min_interval:
            return
        self._last[task] = now
        if finished:
            self._last.pop(task, None)
        percent = round(min(current / total, 1.0) * 100, 1) if total else (100.0 if finished else None)
        await self._send(
            "progress",
            message,
            {
                "task": task,
                "current": current,
                "total": total,
                "unit": unit,
                "item": item[:MAX_ITEM] if item else None,
                "done": finished,
                "percent": percent,
            },
        )

    def task(self, name: str, total: int | None = None, unit: str = "") -> ProgressTask:
        """A counter for one task: ``async with reporter.task("hosts", 10, "hosts") as t: await t.advance()``."""
        return ProgressTask(self, name, total, unit)


class ProgressTask:
    """Counts one task's work and reports it through a ``ProgressReporter``.

    Used as an async context manager, the task reports its final count when the block ends,
    even when the block raised, so a display never keeps a spinner for work that stopped.
    """

    def __init__(self, reporter: ProgressReporter, name: str, total: int | None, unit: str) -> None:
        self.reporter = reporter
        self.name = name
        self.total = total
        self.unit = unit
        self.current = 0
        self.finished = False
        # The (current, total) of the last update that already went out as final, so ``done()``
        # does not send a second "done" event for a task whose count reached its total.
        self._final_sent: tuple[int, int | None] | None = None

    async def _report(self, *, item: str | None = None, message: str = "", done: bool = False) -> None:
        await self.reporter.update(
            self.name,
            current=self.current,
            total=self.total,
            unit=self.unit,
            item=item,
            message=message,
            done=done,
        )
        reached = done or (self.total is not None and self.current >= self.total)
        self._final_sent = (self.current, self.total) if reached else None

    async def start(self, message: str = "") -> None:
        await self._report(message=message)

    async def advance(self, step: int = 1, *, item: str | None = None, message: str = "") -> None:
        self.current += step
        await self._report(item=item, message=message)

    async def set(self, current: int, *, item: str | None = None, message: str = "") -> None:
        self.current = current
        await self._report(item=item, message=message)

    async def set_total(self, total: int | None) -> None:
        self.total = total
        await self._report()

    async def done(self, message: str = "") -> None:
        """Report the final count once. A task that already reported reaching its total is not
        reported again unless ``message`` adds something."""
        if self.finished:
            return
        self.finished = True
        if not message and self._final_sent == (self.current, self.total):
            return
        await self._report(message=message, done=True)

    async def __aenter__(self) -> ProgressTask:
        await self.start()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if exc_type is None:
            await self.done()
            return
        if self._final_sent == (self.current, self.total):
            # Every item was counted before the block failed; the final count already went out.
            self.finished = True
            return
        # Never let a progress failure hide the exception that ended the block.
        with suppress(Exception):
            await self.done("stopped")


def progress_of(ctx: object) -> ProgressReporter:
    """The run's reporter (``ctx.progress``), or a silent one for a stand-in context that has none."""
    reporter = getattr(ctx, "progress", None)
    return reporter if isinstance(reporter, ProgressReporter) else ProgressReporter(None, "")


@contextlib.asynccontextmanager
async def heartbeat(
    task: ProgressTask, interval: float = 5.0, clock: Callable[[], float] = time.monotonic
) -> AsyncIterator[None]:
    """Re-report ``task`` every ``interval`` seconds with the time elapsed while the block runs.

    For work that says nothing on its own for a long time, such as an external scanner, so a
    display shows the run is alive. Nothing is sent when the reporter has no bus.
    """
    if not task.reporter.enabled or interval <= 0:
        yield
        return
    start = clock()

    async def beat() -> None:
        while True:
            await asyncio.sleep(interval)
            if task.finished or (task.total is not None and task.current >= task.total):
                continue
            await task.set(task.current, message=f"{int(clock() - start)}s elapsed")

    ticker = asyncio.create_task(beat())
    try:
        yield
    finally:
        ticker.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await ticker
