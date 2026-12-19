"""Shared download and load logic for every intel feed.

A loader only says where its data lives and how to parse it. The base class downloads over
https with size caps (compressed and expanded), parses the whole payload before touching the
database, then replaces the source's tables and records its snapshot in one transaction. Any
failure leaves the previous snapshot exactly as it was.
"""

from __future__ import annotations

import hashlib
import io
import zipfile
import zlib
from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from typing import Any, ClassVar, Literal
from urllib.parse import urljoin, urlparse

import httpx
from pydantic import BaseModel

from gva.core.progress import ProgressReporter, ProgressTask
from gva.errors import IntelUnavailable
from gva.intel.store import IntelStore, Snapshot

MAX_REDIRECTS = 3
MAX_TEXT = 4000

# table name -> rows, as returned by ``FeedLoader.parse``. Read-only types, so a loader can
# hand back its own lists of tuples without copying them.
Rows = Mapping[str, Sequence[Sequence[Any]]]


def size_text(size: int) -> str:
    """``3_400_000`` -> ``"3.2 MB"``, for progress messages."""
    value = float(size)
    for suffix in ("B", "KB", "MB"):
        if value < 1024:
            return f"{size} B" if suffix == "B" else f"{value:.1f} {suffix}"
        value /= 1024
    return f"{value:.1f} GB"


async def move_to(task: ProgressTask, current: int, *, item: str | None = None, message: str = "") -> None:
    """Move ``task`` to ``current``. Reaching the total is left to ``task.done()``, so it is reported once."""
    if task.total is not None and current >= task.total:
        task.current = current
    else:
        await task.set(current, item=item, message=message)


class FeedRateLimited(IntelUnavailable):
    """The server asked us to slow down (HTTP 429 or 503)."""


class FeedSource(BaseModel):
    """Where a feed lives and how much of it we are willing to accept."""

    name: str
    url: str
    max_bytes: int
    max_expanded_bytes: int
    kind: Literal["json", "csv", "csv-gz", "xml", "xml-zip", "json-zip"]


class HttpsFetcher:
    """The https-only, size-capped download shared by the feed loaders and the rule source fetcher."""

    source: ClassVar[FeedSource]

    def __init__(self, client: httpx.AsyncClient) -> None:
        self.client = client
        # The updater swaps in a live reporter; on its own a loader reports to nobody.
        self.progress = ProgressReporter(None, "")

    # ---- download -------------------------------------------------------------------

    @staticmethod
    def check_url(url: str, name: str) -> None:
        if urlparse(url).scheme != "https":
            raise IntelUnavailable(f"{name}: refusing non-https url")

    async def get(self, url: str, max_bytes: int | None = None, headers: dict[str, str] | None = None) -> bytes:
        """Download one URL: https only, a few https-only redirects, hard size cap."""
        name = self.source.name
        cap = max_bytes or self.source.max_bytes
        for _ in range(MAX_REDIRECTS + 1):
            self.check_url(url, name)
            try:
                async with self.client.stream("GET", url, headers=headers, follow_redirects=False) as resp:
                    if resp.is_redirect:
                        location = resp.headers.get("location")
                        if not location:
                            raise IntelUnavailable(f"{name}: redirect without a location")
                        url = urljoin(url, location)
                        continue
                    if resp.status_code in (429, 503):
                        raise FeedRateLimited(f"{name}: server answered HTTP {resp.status_code} (rate limited)")
                    if resp.status_code != 200:
                        raise IntelUnavailable(f"{name}: server answered HTTP {resp.status_code}")
                    declared = resp.headers.get("content-length")
                    if declared and declared.isdigit() and int(declared) > cap:
                        raise IntelUnavailable(f"{name}: download larger than {cap} bytes")
                    size = int(declared) if declared and declared.isdigit() else None
                    task = self.progress.task(f"{name} download", total=size, unit="bytes")
                    await task.start()
                    body = bytearray()
                    complete = False
                    try:
                        async for chunk in resp.aiter_bytes():
                            body.extend(chunk)
                            if len(body) > cap:
                                raise IntelUnavailable(f"{name}: download larger than {cap} bytes")
                            await move_to(task, len(body))
                        complete = True
                    finally:
                        await task.done("" if complete else "stopped")
                    return bytes(body)
            except httpx.HTTPError as exc:
                raise IntelUnavailable(f"{name}: network error ({type(exc).__name__})") from exc
        raise IntelUnavailable(f"{name}: too many redirects")


class FeedLoader(HttpsFetcher, ABC):
    """One intel source. Subclasses set ``source``, ``columns`` and implement ``parse``."""

    # table -> column order for every table this feed owns and replaces.
    columns: ClassVar[dict[str, tuple[str, ...]]]
    # The table whose row count becomes ``Snapshot.records``.
    primary: ClassVar[str]
    # Incremental feeds upsert instead of clearing their tables first.
    replace_all: ClassVar[bool] = True

    def __init__(self, client: httpx.AsyncClient, url_override: str | None = None) -> None:
        super().__init__(client)
        self.url = url_override or self.source.url
        self.skipped = 0

    async def fetch(self) -> bytes:
        """Download the feed and undo its compression, within the expansion cap."""
        data = await self.get(self.url)
        if self.source.kind in ("csv-gz", "xml-zip", "json-zip"):
            await self.progress.stage(
                f"{self.source.name}: decompressing {size_text(len(data))}", source=self.source.name, bytes=len(data)
            )
        return self.expand(data)

    def expand(self, data: bytes) -> bytes:
        kind, name, cap = self.source.kind, self.source.name, self.source.max_expanded_bytes
        try:
            if kind == "csv-gz":
                out = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data, cap + 1)
            elif kind in ("xml-zip", "json-zip"):
                out = self._unzip_first(data, cap)
            else:
                out = data
        except (zlib.error, zipfile.BadZipFile, EOFError, OSError) as exc:
            raise IntelUnavailable(f"{name}: could not decompress ({type(exc).__name__})") from exc
        if len(out) > cap:
            raise IntelUnavailable(f"{name}: expands beyond {cap} bytes")
        return out

    def _unzip_first(self, data: bytes, cap: int) -> bytes:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            members = [m for m in zf.infolist() if not m.is_dir()]
            if not members:
                raise IntelUnavailable(f"{self.source.name}: empty archive")
            if members[0].file_size > cap:
                raise IntelUnavailable(f"{self.source.name}: expands beyond {cap} bytes")
            with zf.open(members[0]) as handle:
                return handle.read(cap + 1)

    # ---- load -----------------------------------------------------------------------

    @abstractmethod
    def parse(self, payload: bytes) -> Rows:
        """Turn the downloaded bytes into rows per table. Count unusable records in ``self.skipped``."""

    @staticmethod
    def clip(text: object) -> str:
        """Feed text is data: stringify and cap it."""
        return str(text)[:MAX_TEXT]

    def parse_safely(self, payload: bytes) -> Rows:
        try:
            rows = self.parse(payload)
        except IntelUnavailable:
            raise
        except Exception as exc:
            raise IntelUnavailable(f"{self.source.name}: could not parse feed ({type(exc).__name__})") from exc
        if not rows.get(self.primary):
            raise IntelUnavailable(f"{self.source.name}: feed held no usable records; keeping previous data")
        return rows

    async def update(self, store: IntelStore) -> Snapshot:
        """Download, parse, then replace this source's tables atomically."""
        name = self.source.name
        await self.progress.stage(f"{name}: downloading from {urlparse(self.url).hostname}", source=name)
        payload = await self.fetch()
        # Parsing is synchronous CPU work and can take a while on the big feeds, so say so first.
        await self.progress.stage(f"{name}: parsing {size_text(len(payload))}", source=name, bytes=len(payload))
        rows = self.parse_safely(payload)
        records = len(rows[self.primary])
        await self.progress.stage(
            f"{name}: parsed {records} records ({self.skipped} skipped), storing",
            source=name,
            records=records,
            skipped=self.skipped,
        )
        return self.store_rows(store, payload, rows)

    def store_payload(self, store: IntelStore, payload: bytes) -> Snapshot:
        return self.store_rows(store, payload, self.parse_safely(payload))

    def store_rows(self, store: IntelStore, payload: bytes, rows: Rows) -> Snapshot:
        """Replace this source's tables with ``rows`` (already parsed from ``payload``) in one transaction."""
        snap = Snapshot(
            source=self.source.name,
            fetched_at=store.now(),
            sha256=hashlib.sha256(payload).hexdigest(),
            records=len(rows[self.primary]),
            url=self.url,
            skipped=self.skipped,
        )
        try:
            with store.transaction():
                for table, cols in self.columns.items():
                    store.write(table, cols, rows.get(table, []), self.replace_all)
                store.record_snapshot(self.source.name, snap)
        except Exception as exc:
            raise IntelUnavailable(f"{self.source.name}: could not store data ({type(exc).__name__})") from exc
        return snap
