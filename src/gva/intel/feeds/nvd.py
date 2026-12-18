"""NVD CVE 2.0 API loader.

The first run pages through the whole catalogue; later runs only ask for CVEs modified since
the previous snapshot. Everything happens in one transaction, so an interrupted run leaves the
old data untouched. An API key (``NVD_API_KEY``) raises the allowed request rate.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import os
import re
from collections.abc import Awaitable, Callable, Sequence
from datetime import datetime, timedelta
from typing import Any, ClassVar
from urllib.parse import urlencode

import httpx

from gva.errors import IntelUnavailable
from gva.intel.feeds.base import FeedLoader, FeedRateLimited, FeedSource, Rows
from gva.intel.feeds.kev import CVE_RE
from gva.intel.store import IntelStore, Snapshot

PAGE_SIZE = 2000
WINDOW_DAYS = 120
RETRY_WAITS = (10.0, 30.0, 60.0)
METRIC_ORDER = (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"))
MAX_CPE_ROWS_PER_CVE = 2000
# About 300k CVEs exist; a server that keeps paging far past that is broken or hostile.
MAX_PAGES = 1000
CWE_RE = re.compile(r"^CWE-[0-9]{1,6}\Z")


class NvdLoader(FeedLoader):
    source: ClassVar[FeedSource] = FeedSource(
        name="nvd",
        url="https://services.nvd.nist.gov/rest/json/cves/2.0",
        max_bytes=100_000_000,
        max_expanded_bytes=100_000_000,
        kind="json",
    )
    columns: ClassVar[dict[str, tuple[str, ...]]] = {
        "cve": ("id", "published", "cvss_vector", "description"),
        "cve_meta": ("id", "cvss_version", "cvss_score", "severity", "last_modified"),
        "cve_cwe": ("cve_id", "cwe_id"),
        "cve_cpe": ("cve_id", "criteria", "vulnerable", "start_incl", "start_excl", "end_incl", "end_excl"),
    }
    primary: ClassVar[str] = "cve"
    # Tables keyed by a CVE id column, so one CVE's rows can be dropped before it is re-inserted.
    cve_key: ClassVar[dict[str, str]] = {"cve": "id", "cve_meta": "id", "cve_cwe": "cve_id", "cve_cpe": "cve_id"}

    def __init__(
        self,
        client: httpx.AsyncClient,
        url_override: str | None = None,
        api_key: str | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        super().__init__(client, url_override)
        self.api_key = api_key if api_key is not None else os.environ.get("NVD_API_KEY")
        self.sleep = sleep
        self.rejected: list[str] = []

    # ---- parsing ----------------------------------------------------------------------

    def parse(self, payload: bytes) -> Rows:
        """Parse one API page. Rejected CVEs are collected in ``self.rejected``."""
        data = json.loads(payload)
        if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
            raise IntelUnavailable("nvd: unexpected page shape")
        out: dict[str, list[Sequence[Any]]] = {table: [] for table in self.columns}
        for item in data["vulnerabilities"]:
            cve = item.get("cve") if isinstance(item, dict) else None
            cve_id = str(cve.get("id", "")).upper() if isinstance(cve, dict) else ""
            if not isinstance(cve, dict) or not CVE_RE.match(cve_id):
                self.skipped += 1
                continue
            if str(cve.get("vulnStatus", "")).lower() == "rejected":
                self.rejected.append(cve_id)
                continue
            self._parse_cve(cve_id, cve, out)
        return out

    def _parse_cve(self, cve_id: str, cve: dict[str, Any], out: dict[str, list[Sequence[Any]]]) -> None:
        metrics = cve.get("metrics")
        vector, version, score, severity = self._best_metric(metrics if isinstance(metrics, dict) else {})
        english = (d for d in self._dicts(cve.get("descriptions")) if d.get("lang") == "en")
        description = next(english, {}).get("value", "")
        out["cve"].append((cve_id, self.clip(cve.get("published", "")), vector, self.clip(description)))
        out["cve_meta"].append((cve_id, version, score, severity, self.clip(cve.get("lastModified", ""))))
        for weakness in self._dicts(cve.get("weaknesses")):
            for desc in self._dicts(weakness.get("description")):
                value = str(desc.get("value", ""))
                if CWE_RE.match(value):
                    out["cve_cwe"].append((cve_id, value))
        count = 0
        for node in self._dicts(cve.get("configurations")):
            for sub in self._dicts(node.get("nodes")):
                for match in self._dicts(sub.get("cpeMatch")):
                    criteria = str(match.get("criteria", ""))
                    if not criteria.startswith("cpe:2.3:") or count >= MAX_CPE_ROWS_PER_CVE:
                        continue
                    count += 1
                    bounds = (
                        match.get("versionStartIncluding"),
                        match.get("versionStartExcluding"),
                        match.get("versionEndIncluding"),
                        match.get("versionEndExcluding"),
                    )
                    out["cve_cpe"].append(
                        (
                            cve_id,
                            criteria[:300],
                            1 if match.get("vulnerable") is True else 0,
                            *(str(b)[:100] if isinstance(b, str | int | float) else None for b in bounds),
                        )
                    )

    @staticmethod
    def _dicts(value: object) -> list[dict[str, Any]]:
        """The dict entries of a feed list; anything else in it is ignored."""
        return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []

    @staticmethod
    def _best_metric(metrics: dict[str, Any]) -> tuple[str | None, str | None, float | None, str | None]:
        """Pick the newest CVSS version available, preferring NVD's primary entry."""
        for key, version in METRIC_ORDER:
            entries = [e for e in NvdLoader._dicts(metrics.get(key)) if isinstance(e.get("cvssData"), dict)]
            if not entries:
                continue
            entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
            data = entry["cvssData"]
            vector = data.get("vectorString")
            if not isinstance(vector, str) or len(vector) > 600:
                continue
            score = data.get("baseScore")
            usable = isinstance(score, int | float) and not isinstance(score, bool) and math.isfinite(score)
            severity = data.get("baseSeverity")
            return (
                vector,
                version,
                float(score) if usable else None,
                str(severity)[:20] if isinstance(severity, str) else None,
            )
        return None, None, None, None

    # ---- download and store -------------------------------------------------------------

    async def _page(self, params: dict[str, str]) -> bytes:
        headers = {"apiKey": self.api_key} if self.api_key else None
        url = f"{self.url}?{urlencode(params)}"
        for wait in (*RETRY_WAITS, None):
            try:
                return await self.get(url, headers=headers)
            except FeedRateLimited:
                if wait is None:
                    raise
                await self.sleep(wait)
        raise IntelUnavailable("nvd: unreachable")  # pragma: no cover

    def _windows(self, since: datetime | None, until: datetime) -> list[dict[str, str]]:
        if since is None:
            return [{}]
        fmt = "%Y-%m-%dT%H:%M:%S.000"
        out: list[dict[str, str]] = []
        start = since
        while start < until:
            end = min(start + timedelta(days=WINDOW_DAYS), until)
            out.append({"lastModStartDate": start.strftime(fmt), "lastModEndDate": end.strftime(fmt)})
            start = end
        return out or [{}]

    async def update(self, store: IntelStore) -> Snapshot:
        previous = store.snapshot(self.source.name)
        since = previous.fetched_at if previous else None
        started = store.now()
        spacing = 0.6 if self.api_key else 6.0
        digest = hashlib.sha256()
        total = 0
        self.rejected = []
        try:
            with store.transaction():
                if since is None:
                    for table in self.columns:
                        store.conn.execute(f"DELETE FROM {table}")  # noqa: S608
                first = True
                pages = 0
                for window in self._windows(since, started):
                    index = 0
                    while True:
                        if not first:
                            await self.sleep(spacing)
                        first = False
                        pages += 1
                        if pages > MAX_PAGES:
                            raise IntelUnavailable("nvd: too many pages; refusing to keep paging")
                        query = {**window, "resultsPerPage": str(PAGE_SIZE), "startIndex": str(index)}
                        payload = await self._page(query)
                        digest.update(payload)
                        rows = self.parse_page(payload)
                        total += self._store_page(store, rows, upsert=since is not None)
                        info = json.loads(payload)
                        index += len(info["vulnerabilities"])
                        if not info["vulnerabilities"] or index >= int(info.get("totalResults", 0)):
                            break
                if total == 0 and since is None:
                    raise IntelUnavailable("nvd: feed held no usable records; keeping previous data")
                count = store.conn.execute("SELECT COUNT(*) FROM cve").fetchone()[0]
                snap = Snapshot(
                    source="nvd",
                    fetched_at=started,
                    sha256=digest.hexdigest(),
                    records=count,
                    url=self.url,
                    skipped=self.skipped,
                )
                store.record_snapshot("nvd", snap)
        except IntelUnavailable:
            raise
        except Exception as exc:
            raise IntelUnavailable(f"nvd: update failed ({type(exc).__name__})") from exc
        return snap

    def parse_page(self, payload: bytes) -> Rows:
        try:
            return self.parse(payload)
        except IntelUnavailable:
            raise
        except Exception as exc:
            raise IntelUnavailable(f"nvd: could not parse page ({type(exc).__name__})") from exc

    def _store_page(self, store: IntelStore, rows: Rows, upsert: bool) -> int:
        dropped = [r[0] for r in rows["cve"]] + self.rejected
        if upsert or self.rejected:
            for table, key in self.cve_key.items():
                store.conn.executemany(f"DELETE FROM {table} WHERE {key}=?", [(c,) for c in dropped])  # noqa: S608
        self.rejected = []
        for table, cols in self.columns.items():
            store.write(table, cols, rows[table], replace_all=False)
        return len(rows["cve"])
