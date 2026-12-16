"""FIRST EPSS daily scores (probability and percentile, with the score date)."""

from __future__ import annotations

import csv
import io
import re
from typing import ClassVar

from gva.errors import IntelUnavailable
from gva.intel.feeds.base import FeedLoader, FeedSource, Rows
from gva.intel.feeds.kev import CVE_RE

DATE_RE = re.compile(r"score_date:([0-9T:\-.Z]+)")


class EpssLoader(FeedLoader):
    source: ClassVar[FeedSource] = FeedSource(
        name="epss",
        url="https://epss.cyentia.com/epss_scores-current.csv.gz",
        max_bytes=60_000_000,
        max_expanded_bytes=200_000_000,
        kind="csv-gz",
    )
    columns: ClassVar[dict[str, tuple[str, ...]]] = {"epss": ("id", "score", "percentile", "date")}
    primary: ClassVar[str] = "epss"

    def parse(self, payload: bytes) -> Rows:
        text = payload.decode("utf-8", errors="replace")
        lines = text.splitlines()
        date = ""
        if lines and lines[0].startswith("#"):
            found = DATE_RE.search(lines[0])
            date = found.group(1) if found else ""
            lines = lines[1:]
        if not lines or not lines[0].lower().startswith("cve,"):
            raise IntelUnavailable("epss: missing header row")
        rows: list[tuple[str, float, float, str]] = []
        for rec in csv.DictReader(io.StringIO("\n".join(lines))):
            try:
                cve = rec["cve"].strip().upper()
                score, pct = float(rec["epss"]), float(rec["percentile"])
            except (KeyError, ValueError, AttributeError):
                self.skipped += 1
                continue
            if not CVE_RE.match(cve) or not (0.0 <= score <= 1.0) or not (0.0 <= pct <= 1.0):
                self.skipped += 1
                continue
            rows.append((cve, score, pct, date))
        return {"epss": rows}
