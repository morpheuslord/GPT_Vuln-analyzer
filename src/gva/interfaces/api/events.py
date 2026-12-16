"""Per-run event buffer: late subscribers get the history, then live events."""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import AsyncIterator, Callable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from gva.core.run import EventBus, RunEvent


class EventHub:
    """Keeps a run's events (numbered from 1) and streams them to any number of readers.

    Publishing never waits for a reader: readers pull from the buffer. When the buffer is
    full the oldest events are dropped and readers are told how many they missed.
    """

    def __init__(self, capacity: int = 2000) -> None:
        self._buffer: deque[tuple[int, RunEvent]] = deque(maxlen=capacity)
        self._seq = 0
        self._closed = False
        self._wakeup = asyncio.Event()
        self._unsubscribe: Callable[[], None] | None = None

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def last_seq(self) -> int:
        return self._seq

    def attach(self, bus: EventBus) -> None:
        """Receive everything published on a run's event bus."""
        self._unsubscribe = bus.subscribe(self.publish)

    def publish(self, event: RunEvent) -> None:
        """Store an event. ``run_finished`` closes the hub; events after that are ignored."""
        if self._closed:
            return
        self._seq += 1
        self._buffer.append((self._seq, event))
        if event.kind == "run_finished":
            self._closed = True
        self._notify()

    def close(self) -> None:
        """End the stream (used when a run dies without a ``run_finished`` event)."""
        self._closed = True
        if self._unsubscribe is not None:
            self._unsubscribe()
            self._unsubscribe: Callable[[], None] | None = None
        self._notify()

    def _notify(self) -> None:
        self._wakeup.set()
        self._wakeup = asyncio.Event()

    async def stream(self, after: int = 0) -> AsyncIterator[tuple[int, RunEvent, int]]:
        """Yield ``(seq, event, missed)`` for every event after ``after``, until the run ends.

        ``missed`` is how many events were dropped just before this one (0 normally).
        """
        cursor = max(after, 0)
        while True:
            wakeup = self._wakeup
            pending = [(seq, ev) for seq, ev in self._buffer if seq > cursor]
            for seq, event in pending:
                yield seq, event, seq - cursor - 1
                cursor = seq
            if not pending:
                if self._closed:
                    return
                await wakeup.wait()
