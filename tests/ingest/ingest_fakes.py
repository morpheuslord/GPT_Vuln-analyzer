"""Small fakes shared by the ingest tests (imported as ``ingest_fakes``)."""

from __future__ import annotations

import builtins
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

    async def list_children(self, prefix: str) -> builtins.list[str]:
        del prefix  # the fake holds a flat list of keys, so there are no folders
        return []

    def ref(self, key: str) -> ObjectRef:
        body = self.objects[key]
        return ObjectRef(uri=f"mem://{key}", key=key, size=len(body) if isinstance(body, bytes) else None)


class FakeGcsBlob:
    def __init__(self, name: str, data: bytes = b"", updated: datetime | None = None) -> None:
        self.name = name
        self.data = data
        self.size = len(data)
        self.updated = updated or datetime(2026, 12, 16, tzinfo=UTC)
        self.etag = f"etag-{name}"

    def download_as_bytes(self, start: int = 0, end: int | None = None) -> bytes:
        stop = len(self.data) if end is None else end + 1
        return self.data[start:stop]


class FakeGcsListing:
    def __init__(self, blobs: list[FakeGcsBlob], prefixes: set[str]) -> None:
        self._blobs = blobs
        self.prefixes: set[str] = set()
        self._pending_prefixes = prefixes

    def __iter__(self):  # type: ignore[no-untyped-def]
        yield from self._blobs
        self.prefixes = self._pending_prefixes


class FakeGcsBucket:
    def __init__(self, client: FakeGcsClient) -> None:
        self.client = client

    def blob(self, name: str) -> FakeGcsBlob:
        self.client.calls.append(f"download {name}")
        return self.client.blobs[name]

    def get_blob(self, name: str) -> FakeGcsBlob | None:
        return self.client.blobs.get(name)


class FakeGcsClient:
    """Duck-types the parts of ``google.cloud.storage.Client`` GCSSource uses."""

    def __init__(self, objects: dict[str, bytes], error: Exception | None = None) -> None:
        self.blobs = {name: FakeGcsBlob(name, data) for name, data in objects.items()}
        self.calls: list[str] = []
        self.error = error

    def list_blobs(self, bucket, prefix="", start_offset=None, delimiter=None, max_results=None):  # type: ignore[no-untyped-def]
        self.calls.append(f"list {prefix!r} start={start_offset!r} delimiter={delimiter!r}")
        if self.error is not None:
            raise self.error
        names = sorted(n for n in self.blobs if n.startswith(prefix) and (start_offset is None or n >= start_offset))
        if delimiter is None:
            return FakeGcsListing([self.blobs[n] for n in names][: max_results or None], set())
        direct = [self.blobs[n] for n in names if "/" not in n[len(prefix) :]]
        prefixes = {prefix + n[len(prefix) :].split("/")[0] + "/" for n in names if "/" in n[len(prefix) :]}
        return FakeGcsListing(direct, prefixes)

    def bucket(self, name: str) -> FakeGcsBucket:
        return FakeGcsBucket(self)


class FakeAzureBlob:
    def __init__(self, name: str, data: bytes = b"") -> None:
        self.name = name
        self.data = data
        self.size = len(data)
        self.last_modified = datetime(2026, 12, 16, tzinfo=UTC)
        self.etag = f'"0x{abs(hash(name)) % 10**8:X}"'


class FakeAzureDownloader:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def chunks(self):  # type: ignore[no-untyped-def]
        for start in range(0, len(self.data), 1000):
            yield self.data[start : start + 1000]


class FakeContainerClient:
    """Duck-types the parts of ``azure.storage.blob.ContainerClient`` AzureBlobSource uses."""

    def __init__(self, objects: dict[str, bytes], error: Exception | None = None) -> None:
        self.blobs = {name: FakeAzureBlob(name, data) for name, data in objects.items()}
        self.calls: list[str] = []
        self.error = error

    def get_container_properties(self) -> dict[str, str]:
        self.calls.append("properties")
        if self.error is not None:
            raise self.error
        return {"name": "c"}

    def list_blobs(self, name_starts_with: str = ""):  # type: ignore[no-untyped-def]
        self.calls.append(f"list {name_starts_with!r}")
        return [self.blobs[n] for n in sorted(self.blobs) if n.startswith(name_starts_with)]

    def walk_blobs(self, name_starts_with: str = "", delimiter: str = "/"):  # type: ignore[no-untyped-def]
        names = sorted(n for n in self.blobs if n.startswith(name_starts_with))
        seen: dict[str, FakeAzureBlob] = {}
        for n in names:
            rest = n[len(name_starts_with) :]
            key = name_starts_with + rest.split("/")[0] + ("/" if "/" in rest else "")
            seen.setdefault(key, FakeAzureBlob(key))
        return list(seen.values())

    def download_blob(self, name: str) -> FakeAzureDownloader:
        self.calls.append(f"download {name}")
        return FakeAzureDownloader(self.blobs[name].data)
