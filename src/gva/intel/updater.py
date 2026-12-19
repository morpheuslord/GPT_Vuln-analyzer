"""Runs the feed loaders and reports how fresh the local snapshots are."""

from __future__ import annotations

import sqlite3
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel

from gva.core.progress import ProgressReporter
from gva.errors import ConfigError, IntelUnavailable
from gva.intel.feeds import FEED_CLASSES
from gva.intel.feeds.base import move_to
from gva.intel.store import IntelStore, Snapshot
from gva.settings import Settings

if TYPE_CHECKING:
    from gva.core.run import EventBus


# Not a feed: the name that runs the same updater as ``gva rules update``.
RULES_SOURCE = "rules"
RULES_PREFIX = RULES_SOURCE + ":"


class SourceResult(BaseModel):
    """Outcome of updating one source. ``detail`` is a one-line summary for sources without a single snapshot."""

    ok: bool
    snapshot: Snapshot | None = None
    error: str | None = None
    detail: str = ""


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
        rules_printer: Callable[[str], None] | None = None,
    ) -> None:
        self.settings = settings
        self.client = client
        self.now = now
        # Where the rule update shows each step as it happens (the rules log is written either way).
        self.rules_printer = rules_printer

    @property
    def db_path(self) -> Path:
        return self.settings.intel_db

    def _validate(self, sources: list[str] | None, overrides: dict[str, str]) -> list[str]:
        names = sources or list(FEED_CLASSES)
        known = [*FEED_CLASSES, RULES_SOURCE]
        unknown = sorted((set(names) | set(overrides)) - set(known))
        if unknown:
            raise ConfigError(f"Unknown intel source(s): {', '.join(unknown)}. Known: {', '.join(known)}")
        if RULES_SOURCE in overrides:
            raise ConfigError("rules has no --url override; set [settings.rules] sources_url instead")
        for name, url in overrides.items():
            if urlparse(url).scheme.lower() != "https":
                raise ConfigError(f"Override URL for {name} must be https")
        return [n for n in known if n in names]

    async def _update_rules(self) -> SourceResult:
        """Fetch every enabled rule source, exactly as ``gva rules update`` does."""
        from gva.rules.audit import RulesLog
        from gva.rules.sources import SourceManager

        log = RulesLog.default(self.settings)
        if self.rules_printer is not None:
            log.attach(self.rules_printer)
        report = await SourceManager(self.settings, log, self.client).update()
        failed = [f"{item.id}: {item.message}" for item in report.results if not item.ok]
        rules = sum(item.rules_loaded for item in report.results)
        detail = f"{len(report.results) - len(failed)} of {len(report.results)} sources, {rules} rules"
        return SourceResult(ok=not failed, error="; ".join(failed) or None, detail=detail)

    async def update(
        self,
        sources: list[str] | None = None,
        overrides: dict[str, str] | None = None,
        *,
        events: EventBus | None = None,
        run_id: str | None = None,
    ) -> UpdateReport:
        """Update the named sources (all by default). Unknown names or non-https overrides raise ``ConfigError``.

        With ``events``, progress is published as it happens: a ``run_started``, a ``progress``
        count over the sources, a ``stage`` per source as it downloads, parses and stores, byte
        counts while downloading, a ``warning`` for each source that fails, and ``run_finished``.
        """
        overrides = overrides or {}
        names = self._validate(sources, overrides)
        rid = run_id or f"intel-{uuid.uuid4().hex[:12]}"
        progress = ProgressReporter(events, rid, min_interval=self.settings.progress.event_interval)
        await self._announce(events, rid, "run_started", "intel update")
        store = IntelStore.open(self.db_path)
        owned = self.client is None
        client = self.client or httpx.AsyncClient(timeout=60, headers={"User-Agent": "gva-intel"})
        results: dict[str, SourceResult] = {}
        overall = progress.task("sources", total=len(names), unit="sources")
        try:
            await overall.start()
            for position, name in enumerate(names, start=1):
                await progress.stage(f"{name}: updating ({position}/{len(names)})", source=name)
                if name == RULES_SOURCE:
                    try:
                        results[name] = await self._update_rules()
                    except (IntelUnavailable, ConfigError) as exc:
                        results[name] = SourceResult(ok=False, error=str(exc))
                    await move_to(overall, position, item=name)
                    continue
                loader = FEED_CLASSES[name](client, overrides.get(name))
                loader.progress = progress
                try:
                    snap = await loader.update(store)
                    results[name] = SourceResult(ok=True, snapshot=snap)
                    await progress.stage(f"{name}: stored {snap.records} records", source=name, records=snap.records)
                except IntelUnavailable as exc:
                    results[name] = SourceResult(ok=False, error=str(exc))
                    await progress.warning(f"{name}: failed ({exc})", source=name)
                except (httpx.HTTPError, sqlite3.Error, OSError, ValueError) as exc:
                    results[name] = SourceResult(ok=False, error=f"{name}: unexpected {type(exc).__name__}")
                    await progress.warning(f"{name}: failed (unexpected {type(exc).__name__})", source=name)
                await move_to(overall, position, item=name)
        finally:
            await overall.done()
            store.close()
            if owned:
                await client.aclose()
        report = UpdateReport(results=results)
        await self._announce(events, rid, "run_finished", "intel update", exit_code=0 if report.all_ok else 3)
        return report

    @staticmethod
    async def _announce(events: EventBus | None, run_id: str, kind: str, message: str, **data: object) -> None:
        if events is None:
            return
        from gva.core.run import RunEvent

        await events.publish(RunEvent(run_id=run_id, kind=kind, message=message, data=dict(data)))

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
        # Installed rule sources sit next to the feeds as ``rules:<id>``; they are never "missing".
        for name in [*FEED_CLASSES, *(key for key in snaps if key.startswith(RULES_PREFIX))]:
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
