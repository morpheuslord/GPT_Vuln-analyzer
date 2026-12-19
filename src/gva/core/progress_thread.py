"""Progress from code that runs in a worker thread.

Several tools read files and parse them in a thread (``asyncio.to_thread``) so the event loop
stays free. ``ProgressReporter`` is async and publishes on the loop, so a thread cannot call it
directly. ``ThreadProgress`` is the bridge: the worker calls its plain methods, which queue the
call on the loop, and ``ThreadProgress.run`` forwards the queue to the reporter in order while
the worker runs.

Updates are throttled on the worker side with the reporter's interval, so a loop over millions
of lines queues a handful of events, not one per line. A finished task, a task reaching its
total and the first update always go out.

Without a reporter (or with one that has no bus) every method is a cheap no-op, so library code
can take ``progress: ThreadProgress | None = None`` and report unconditionally.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from collections.abc import Callable
from types import TracebackType
from typing import TYPE_CHECKING, Any, TypeVar

from gva.errors import RECOVERABLE_ERRORS

if TYPE_CHECKING:
    from gva.core.progress import ProgressReporter

logger = logging.getLogger(__name__)

T = TypeVar("T")
_Call = tuple[str, tuple[Any, ...], dict[str, Any]]


class ThreadProgress:
    """Thread-safe front for a ``ProgressReporter``; see the module docstring."""

    def __init__(
        self, reporter: ProgressReporter | None = None, *, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.reporter = reporter if reporter is not None and reporter.enabled else None
        self.min_interval = reporter.min_interval if reporter is not None else 0.0
        self._clock = clock
        self._last: dict[str, float] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        self._pending: deque[_Call] | None = None
        self._wake: asyncio.Event | None = None

    @property
    def enabled(self) -> bool:
        return self.reporter is not None

    async def run(self, fn: Callable[..., T], /, *args: Any) -> T:
        """Run ``fn(*args)`` in a worker thread and publish what it reports while it runs."""
        if self.reporter is None:
            return await asyncio.to_thread(fn, *args)
        # The worker appends to a deque (thread-safe) and only pokes the loop to look at it. Callbacks
        # scheduled from a thread are not guaranteed to run before the thread's result comes back, so
        # the deque, not the loop's callback order, is what keeps every event and their order.
        pending: deque[_Call] = deque()
        wake = asyncio.Event()
        finished = False

        async def drain() -> None:
            while True:
                await wake.wait()
                wake.clear()
                while pending:
                    await self._publish(pending.popleft())
                if finished:
                    return

        self._loop, self._pending, self._wake = asyncio.get_running_loop(), pending, wake
        task = asyncio.create_task(drain())
        try:
            return await asyncio.to_thread(fn, *args)
        finally:
            # The worker has returned, so everything it reported is already in ``pending``.
            self._loop = self._pending = self._wake = None
            finished = True
            wake.set()
            await task

    async def _publish(self, call: _Call) -> None:
        if self.reporter is None:
            return
        name, args, kwargs = call
        try:
            await getattr(self.reporter, name)(*args, **kwargs)
        except RECOVERABLE_ERRORS:  # progress must never break the work it describes
            logger.exception("Could not publish %s from a worker thread", name)

    def _put(self, name: str, *args: Any, **kwargs: Any) -> None:
        loop, pending, wake = self._loop, self._pending, self._wake
        if self.reporter is None or loop is None or pending is None or wake is None:
            return
        pending.append((name, args, kwargs))
        try:
            loop.call_soon_threadsafe(wake.set)
        except RuntimeError:  # the loop closed while a cancelled worker was still running
            return

    def stage(self, message: str, **data: Any) -> None:
        self._put("stage", message, **data)

    def warning(self, message: str, **data: Any) -> None:
        self._put("warning", message, **data)

    def update(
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
        if self.reporter is None:
            return
        finished = done or (total is not None and current >= total)
        now = self._clock()
        last = self._last.get(task)
        if not finished and last is not None and now - last < self.min_interval:
            return
        self._last[task] = now
        if finished:
            self._last.pop(task, None)
        self._put("update", task, current=current, total=total, unit=unit, item=item, message=message, done=done)

    def task(self, name: str, total: int | None = None, unit: str = "") -> ThreadTask:
        """A counter for one task: ``with progress.task("lines", unit="lines") as t: t.advance()``."""
        return ThreadTask(self, name, total, unit)


class ThreadTask:
    """The worker-thread twin of ``ProgressTask``. As a context manager it always reports its end."""

    def __init__(self, progress: ThreadProgress, name: str, total: int | None, unit: str) -> None:
        self.progress = progress
        self.name = name
        self.total = total
        self.unit = unit
        self.current = 0
        self.finished = False

    def _report(self, *, item: str | None = None, message: str = "", done: bool = False) -> None:
        self.progress.update(
            self.name, current=self.current, total=self.total, unit=self.unit, item=item, message=message, done=done
        )

    def start(self, message: str = "") -> None:
        self._report(message=message)

    def advance(self, step: int = 1, *, item: str | None = None, message: str = "") -> None:
        self.current += step
        self._report(item=item, message=message)

    def set(self, current: int, *, item: str | None = None, message: str = "") -> None:
        self.current = current
        self._report(item=item, message=message)

    def set_total(self, total: int | None) -> None:
        self.total = total
        self._report()

    def done(self, message: str = "") -> None:
        if self.finished:
            return
        self.finished = True
        self._report(message=message, done=True)

    def __enter__(self) -> ThreadTask:
        self.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.done("stopped" if exc_type is not None else "")
