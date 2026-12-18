"""MITRE CAPEC attack patterns and the CWEs they relate to."""

from __future__ import annotations

import json
from typing import ClassVar

from defusedxml import ElementTree  # type: ignore[import-untyped]  # defusedxml ships no type hints

from gva.intel.feeds.base import FeedLoader, FeedSource, Rows
from gva.intel.feeds.cwe import local


class CapecLoader(FeedLoader):
    source: ClassVar[FeedSource] = FeedSource(
        name="capec",
        url="https://capec.mitre.org/data/xml/capec_latest.xml",
        max_bytes=20_000_000,
        max_expanded_bytes=20_000_000,
        kind="xml",
    )
    columns: ClassVar[dict[str, tuple[str, ...]]] = {"capec": ("id", "name", "cwe_json")}
    primary: ClassVar[str] = "capec"

    def parse(self, payload: bytes) -> Rows:
        root = ElementTree.fromstring(payload, forbid_dtd=True)
        rows: list[tuple[str, str, str]] = []
        for node in root.iter():
            if local(node.tag) != "Attack_Pattern":
                continue
            number = node.get("ID", "")
            if not number.isdigit():
                self.skipped += 1
                continue
            related = (r.get("CWE_ID") or "" for r in node.iter() if local(r.tag) == "Related_Weakness")
            cwes = sorted({f"CWE-{n}" for n in related if n.isdigit()})
            rows.append((f"CAPEC-{number}", self.clip(node.get("Name", "")), json.dumps(cwes)))
        return {"capec": rows}
