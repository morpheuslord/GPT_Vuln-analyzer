"""CTID Mappings Explorer: expert CVE to ATT&CK technique mappings."""

from __future__ import annotations

import json
from typing import ClassVar

from gva.errors import IntelUnavailable
from gva.intel.feeds.attack import TECHNIQUE_RE
from gva.intel.feeds.base import FeedLoader, FeedSource, Rows
from gva.intel.feeds.kev import CVE_RE


class CtidLoader(FeedLoader):
    source: ClassVar[FeedSource] = FeedSource(
        name="ctid",
        url=(
            "https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/"
            "main/mappings/nvd/attack-16.1/nvd-json/nvd-attack-16.1-mappings.json"
        ),
        max_bytes=50_000_000,
        max_expanded_bytes=50_000_000,
        kind="json",
    )
    columns: ClassVar[dict[str, tuple[str, ...]]] = {"attack_cve": ("cve_id", "technique_id", "mapping_type")}
    primary: ClassVar[str] = "attack_cve"

    def parse(self, payload: bytes) -> Rows:
        data = json.loads(payload)
        if not isinstance(data, dict) or not isinstance(data.get("mapping_objects"), list):
            raise IntelUnavailable("ctid: unexpected feed shape")
        rows: list[tuple[str, str, str]] = []
        seen: set[tuple[str, str]] = set()
        for obj in data["mapping_objects"]:
            if not isinstance(obj, dict):
                self.skipped += 1
                continue
            cve = str(obj.get("capability_id", "")).strip().upper()
            technique = str(obj.get("attack_object_id", "")).strip().upper()
            if not CVE_RE.match(cve) or not TECHNIQUE_RE.match(technique):
                self.skipped += 1
                continue
            if (cve, technique) not in seen:
                seen.add((cve, technique))
                rows.append((cve, technique, self.clip(obj.get("mapping_type", ""))))
        return {"attack_cve": rows}
