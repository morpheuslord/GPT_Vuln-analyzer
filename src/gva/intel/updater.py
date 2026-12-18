"""Runs the feed loaders and reports how fresh the local snapshots are."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel

from gva.errors import ConfigError, IntelUnavailable
from gva.intel.feeds import FEED_CLASSES
from gva.intel.store import IntelStore, Snapshot
from gva.settings import Settings

DB_NAME = "intel.db"


class SourceResult(BaseModel):
    """Outcome of updating one source."""

    ok: bool
    snapshot: Snapshot | None = None
    error: str | None = None


class UpdateReport(BaseModel):
    results: dict[str, SourceResult]

    @property
    def all_ok(self) -> bool:
        return all(r.ok for r in self.results.values())


class SnapshotStatus(BaseModel):
    """How one source looks right now. ``missing`` means it was never downloaded."""

    source: str
    fetched_at: datetime | None
    age_days: float | None
    records: int | None
    stale: bool
    missing: bool


class IntelUpdater:
    """Updates intel sources into ``<data_dir>/intel.db``; each source succeeds or fails alone."""

    def __init__(
        self,
        settings: Settings,
        client: httpx.AsyncClient | None = None,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.settings = settings
        self.client = client
        self.now = now

    @property
    def db_path(self) -> Path:
        return self.settings.data_dir / DB_NAME

    def _validate(self, sources: list[str] | None, overrides: dict[str, str]) -> list[str]:
        names = sources or list(FEED_CLASSES)
        unknown = sorted((set(names) | set(overrides)) - set(FEED_CLASSES))
        if unknown:
            raise ConfigError(f"Unknown intel source(s): {', '.join(unknown)}. Known: {', '.join(FEED_CLASSES)}")
        for name, url in overrides.items():
            if urlparse(url).scheme != "https":
                raise ConfigError(f"Override URL for {name} must be https")
        return [n for n in FEED_CLASSES if n in names]

    async def update(self, sources: list[str] | None = None, overrides: dict[str, str] | None = None) -> UpdateReport:
        """Update the named sources (all by default). Unknown names or non-https overrides raise ``ConfigError``."""
        overrides = overrides or {}
        names = self._validate(sources, overrides)
        store = IntelStore.open(self.db_path)
        owned = self.client is None
        client = self.client or httpx.AsyncClient(timeout=60, headers={"User-Agent": "gva-intel"})
        results: dict[str, SourceResult] = {}
        try:
            for name in names:
                loader = FEED_CLASSES[name](client, overrides.get(name))
                try:
                    results[name] = SourceResult(ok=True, snapshot=await loader.update(store))
                except IntelUnavailable as exc:
                    results[name] = SourceResult(ok=False, error=str(exc))
                except Exception as exc:  # noqa: BLE001 - one source must never stop the others
                    results[name] = SourceResult(ok=False, error=f"{name}: unexpected {type(exc).__name__}")
        finally:
            store.close()
            if owned:
                await client.aclose()
        return UpdateReport(results=results)

    def status(self) -> list[SnapshotStatus]:
        """One row per known source. Reads the database only if it exists, so status never creates files."""
        snaps: dict[str, Snapshot] = {}
        if self.db_path.exists():
            store = IntelStore.open_readonly(self.db_path)
            try:
                snaps = store.snapshots()
            finally:
                store.close()
        limit = self.settings.intel_max_age_days
        rows: list[SnapshotStatus] = []
        for name in FEED_CLASSES:
            snap = snaps.get(name)
            if snap is None:
                rows.append(
                    SnapshotStatus(source=name, fetched_at=None, age_days=None, records=None, stale=False, missing=True)
                )
                continue
            age = max((self.now() - snap.fetched_at).total_seconds() / 86400, 0.0)
            rows.append(
                SnapshotStatus(
                    source=name,
                    fetched_at=snap.fetched_at,
                    age_days=age,
                    records=snap.records,
                    stale=age > limit,
                    missing=False,
                )
            )
        return rows
