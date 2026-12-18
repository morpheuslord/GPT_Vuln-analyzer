"""MITRE CWE catalogue (weakness names)."""

from __future__ import annotations

from typing import ClassVar

from defusedxml import ElementTree  # type: ignore[import-untyped]  # defusedxml ships no type hints

from gva.intel.feeds.base import FeedLoader, FeedSource, Rows


def local(tag: str) -> str:
    """Element name without its XML namespace."""
    return tag.rsplit("}", 1)[-1]


class CweLoader(FeedLoader):
    source: ClassVar[FeedSource] = FeedSource(
        name="cwe",
        url="https://cwe.mitre.org/data/xml/cwec_latest.xml.zip",
        max_bytes=20_000_000,
        max_expanded_bytes=100_000_000,
        kind="xml-zip",
    )
    columns: ClassVar[dict[str, tuple[str, ...]]] = {"cwe": ("id", "name")}
    primary: ClassVar[str] = "cwe"

    def parse(self, payload: bytes) -> Rows:
        # forbid_dtd rejects entity tricks (XXE, billion laughs) before anything expands.
        root = ElementTree.fromstring(payload, forbid_dtd=True)
        rows: list[tuple[str, str]] = []
        for node in root.iter():
            if local(node.tag) != "Weakness":
                continue
            number = node.get("ID", "")
            if not number.isdigit():
                self.skipped += 1
                continue
            rows.append((f"CWE-{number}", self.clip(node.get("Name", ""))))
        return {"cwe": rows}
