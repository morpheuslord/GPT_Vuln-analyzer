"""CISA Known Exploited Vulnerabilities catalogue."""

from __future__ import annotations

import json
import re
from typing import ClassVar

from gva.errors import IntelUnavailable
from gva.intel.feeds.base import FeedLoader, FeedSource, Rows

CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,7}\Z")  # \Z, not $, so a trailing newline is refused


class KevLoader(FeedLoader):
    source: ClassVar[FeedSource] = FeedSource(
        name="kev",
        url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        max_bytes=20_000_000,
        max_expanded_bytes=20_000_000,
        kind="json",
    )
    columns: ClassVar[dict[str, tuple[str, ...]]] = {"kev": ("id", "added")}
    primary: ClassVar[str] = "kev"

    def parse(self, payload: bytes) -> Rows:
        data = json.loads(payload)
        if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
            raise IntelUnavailable("kev: unexpected feed shape")
        rows: list[tuple[str, str]] = []
        for item in data["vulnerabilities"]:
            cve = str(item.get("cveID", "")).strip().upper() if isinstance(item, dict) else ""
            if not CVE_RE.match(cve):
                self.skipped += 1
                continue
            rows.append((cve, self.clip(item.get("dateAdded", ""))))
        return {"kev": rows}
