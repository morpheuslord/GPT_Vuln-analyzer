"""What a geo run covered: addresses looked up, the sources asked and how many matched."""

from __future__ import annotations

from collections import Counter
from typing import Any

from gva.core.evidence import Coverage, CoverageItem
from gva.tools.net_coverage import counts, item, listing, plural, sample_line

SPECIAL = {"private", "loopback", "reserved"}


class GeoCoverage:
    """Builds the coverage record from the geo tool's entries and verdicts. Pure."""

    def build(self, data: dict[str, Any], verdicts: dict[str, dict[str, Any]]) -> Coverage:
        entries: list[dict[str, Any]] = data.get("entries", [])
        looked_up = [e for e in entries if e["readings"] or e["errors"] or not (SPECIAL & set(e["flags"]))]
        special = len(entries) - len(looked_up)
        sources = data.get("providers") or sorted({r["source"] for e in entries for r in e["readings"]})
        readings = sum(len(e["readings"]) for e in entries)
        errors = sum(len(e["errors"]) for e in entries)
        levels = Counter(v.get("level", "none") for ip, v in verdicts.items() if any(e["ip"] == ip for e in looked_up))
        matched = sum(n for level, n in levels.items() if level != "none")
        names = sorted({n for e in entries for n in e.get("names", [])})

        items: list[CoverageItem] = [
            item("targets", f"{len(names):,} ({listing((sample_line(n, 60) for n in names), limit=4)})"),
            item(
                "addresses",
                f"{len(entries):,}: {len(looked_up):,} looked up, {special:,} private or reserved (not looked up)",
            ),
            item("sources asked", listing(sources) if sources else "none configured"),
            item("lookups", f"{readings:,} answered, {errors:,} failed or warned"),
            item("matches", f"{matched:,} of {len(looked_up):,} located"),
            item(
                "verdict precision",
                counts(((lvl, levels.get(lvl, 0)) for lvl in ("city", "country", "none")), empty="none"),
            ),
            item("ASN found", f"{sum(1 for e in entries if e['asn'].get('asn')):,}"),
            item("reverse DNS names", f"{sum(1 for e in entries if e.get('rdns')):,}"),
        ]
        empty_reason = None
        if not entries:
            empty_reason = "No address was resolved from the targets, so nothing was looked up."
        elif not looked_up:
            empty_reason = "Every address was private or reserved, so none was sent to a geolocation source."
        elif not sources:
            empty_reason = "No geolocation source was available, so addresses were not located."
        summary = (
            f"Looked up {plural(len(looked_up), 'address', 'addresses')} with "
            f"{plural(len(sources), 'source')}: {matched:,} located"
        )
        sample = [self._line(e["ip"], verdicts.get(e["ip"], {}), e["asn"]) for e in looked_up[:5]]
        return Coverage(summary=summary + ".", items=items, sample=sample, empty_reason=empty_reason)

    @staticmethod
    def _line(ip: str, verdict: dict[str, Any], asn: dict[str, Any]) -> str:
        place = ", ".join(str(p) for p in (verdict.get("city"), verdict.get("country_code")) if p) or "not located"
        number = f" AS{asn['asn']}" if asn.get("asn") else ""
        return sample_line(f"{ip} {place} ({verdict.get('level', 'none')}){number}", 120)
