"""Small fakes shared by the ingest tests (imported as ``ingest_fakes``)."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Iterable
from datetime import UTC, datetime

from gva.ingest.sources import LogSource, ObjectRef

Body = bytes | Callable[[], Iterable[bytes]]


class MemorySource(LogSource):
    """A log source held in memory.

    Each object is either bytes (served in ``chunk`` sized pieces) or a callable returning an
    iterable of chunks, which lets a test stream gigabytes lazily or raise half way through.
    """

    def __init__(self, objects: dict[str, Body], chunk: int = 65536, modified: datetime | None = None) -> None:
        super().__init__()
        self.objects = objects
        self.chunk = chunk
        self.modified = modified or datetime(2026, 12, 16, tzinfo=UTC)
        self.opened: list[str] = []

    def describe(self) -> str:
        return "memory"

    def identity(self) -> str:
        return "test identity"

    async def list(self, since: datetime | None, cursor: str | None) -> AsyncIterator[ObjectRef]:
        for key in sorted(self.objects):
            if cursor is not None and key <= cursor:
                continue
            body = self.objects[key]
            size = len(body) if isinstance(body, bytes) else None
            yield ObjectRef(uri=f"mem://{key}", key=key, size=size, modified=self.modified)

    async def open(self, ref: ObjectRef) -> AsyncIterator[bytes]:
        self.opened.append(ref.key)
        body = self.objects[ref.key]
        if isinstance(body, bytes):
            for start in range(0, len(body), self.chunk):
                yield body[start : start + self.chunk]
            return
        for piece in body():
            yield piece

    def ref(self, key: str) -> ObjectRef:
        body = self.objects[key]
        return ObjectRef(uri=f"mem://{key}", key=key, size=len(body) if isinstance(body, bytes) else None)
