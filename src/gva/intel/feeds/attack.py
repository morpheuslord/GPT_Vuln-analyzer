"""MITRE ATT&CK enterprise techniques from the STIX bundle."""

from __future__ import annotations

import json
import re
from typing import ClassVar

from gva.errors import IntelUnavailable
from gva.intel.feeds.base import FeedLoader, FeedSource, Rows

TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


class AttackLoader(FeedLoader):
    source: ClassVar[FeedSource] = FeedSource(
        name="attack",
        url=(
            "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
            "enterprise-attack/enterprise-attack.json"
        ),
        max_bytes=80_000_000,
        max_expanded_bytes=80_000_000,
        kind="json",
    )
    columns: ClassVar[dict[str, tuple[str, ...]]] = {"attack": ("id", "name")}
    primary: ClassVar[str] = "attack"

    def parse(self, payload: bytes) -> Rows:
        bundle = json.loads(payload)
        is_bundle = isinstance(bundle, dict) and bundle.get("type") == "bundle"
        if not is_bundle or not isinstance(bundle.get("objects"), list):
            raise IntelUnavailable("attack: not a STIX bundle")
        rows: list[tuple[str, str]] = []
        for obj in bundle["objects"]:
            if not isinstance(obj, dict) or obj.get("type") != "attack-pattern":
                continue
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue
            technique = next(
                (
                    ref.get("external_id")
                    for ref in obj.get("external_references") or []
                    if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack"
                ),
                None,
            )
            if not isinstance(technique, str) or not TECHNIQUE_RE.match(technique):
                self.skipped += 1
                continue
            rows.append((technique, self.clip(obj.get("name", ""))))
        return {"attack": rows}
