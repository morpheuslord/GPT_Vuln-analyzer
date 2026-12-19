"""Decides what location, if any, several geo sources agree on. It never invents a value."""

from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter

from gva.tools.geo.models import GeoReading, GeoVerdict

EARTH_RADIUS_KM = 6371.0


class GeoConsensus:
    """Needs at least ``min_sources`` answers. Disagreement drops precision, down to nothing."""

    def __init__(self, min_sources: int = 2, city_radius_km: float = 100.0) -> None:
        self.min_sources = min_sources
        self.city_radius_km = city_radius_km

    @staticmethod
    def distance_km(a: GeoReading, b: GeoReading) -> float:
        """Great-circle distance between two readings that both have coordinates."""
        if a.lat is None or a.lon is None or b.lat is None or b.lon is None:
            raise ValueError("both readings need coordinates")
        p1, p2 = math.radians(a.lat), math.radians(b.lat)
        dphi, dlam = p2 - p1, math.radians(b.lon - a.lon)
        h = math.sin(dphi / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dlam / 2) ** 2
        return 2 * EARTH_RADIUS_KM * math.asin(min(1.0, math.sqrt(h)))

    @staticmethod
    def _norm(name: str | None) -> str:
        text = unicodedata.normalize("NFKD", name or "")
        text = "".join(c for c in text if not unicodedata.combining(c)).casefold()
        return re.sub(r"[^a-z0-9]+", " ", text).strip()

    def _same_city(self, a: GeoReading, b: GeoReading) -> bool:
        """Equal names, or one name starting with the other ('Frankfurt' and 'Frankfurt am Main')."""
        x, y = self._norm(a.city), self._norm(b.city)
        return not x or not y or x == y or x.startswith(y + " ") or y.startswith(x + " ")

    def _located(self, a: GeoReading, b: GeoReading) -> bool:
        return (
            a.lat is not None
            and b.lat is not None
            and self.distance_km(a, b) <= self.city_radius_km
            and self._same_city(a, b)
        )

    def decide(self, readings: list[GeoReading]) -> GeoVerdict:
        """Combine readings (in priority order). The result only contains values some source returned."""
        usable = [r for r in readings if r.country_code]
        verdict = GeoVerdict(sources=[r.source for r in readings])
        if len(usable) < self.min_sources:
            verdict.reasons.append(f"needs at least {self.min_sources} sources with a country; got {len(usable)}")
            return verdict

        counts = Counter(r.country_code for r in usable)
        country, top = counts.most_common(1)[0]
        if len(counts) > 1 and not (len(usable) >= 3 and top > len(usable) / 2):
            verdict.disagreeing = [r.source for r in usable]
            verdict.lowered = True
            verdict.reasons.append("sources disagree on the country, so no location is reported")
            return verdict

        group = [r for r in usable if r.country_code == country]
        verdict.level, verdict.country_code = "country", country
        verdict.agreeing = [r.source for r in group]
        verdict.disagreeing = [r.source for r in usable if r.country_code != country]
        if verdict.disagreeing:
            verdict.lowered = True
            verdict.reasons.append("a majority agrees on the country; dissenting sources are listed")

        for first in group:
            matches = [r for r in group if r is not first and self._located(first, r)]
            if first.lat is not None and matches:
                verdict.level = "city"
                verdict.city = first.city or next((m.city for m in matches if m.city), None)
                verdict.lat, verdict.lon = first.lat, first.lon
                verdict.agreeing = [first.source, *(m.source for m in matches)]
                return verdict
        verdict.lowered = True
        verdict.reasons.append("no two sources agree on a city, so the location is limited to the country")
        return verdict
