"""Inputs and records for the geo tool."""

from __future__ import annotations

import math
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Level = Literal["none", "country", "city"]
_COUNTRY = re.compile(r"^[A-Za-z]{2}$")


class GeoInputs(BaseModel):
    """Addresses or host names to locate."""

    model_config = ConfigDict(extra="forbid")

    targets: list[str] = Field(min_length=1, max_length=256, json_schema_extra={"primary": True})
    max_concurrency: int = Field(default=4, ge=1, le=32)

    @field_validator("targets")
    @classmethod
    def _clean(cls, value: list[str]) -> list[str]:
        cleaned = [t.strip() for t in value]
        for target in cleaned:
            if not target or len(target) > 253 or any(ord(c) < 33 for c in target):
                raise ValueError(f"bad target: {target[:40]!r}")
        return cleaned


class GeoReading(BaseModel):
    """What one geo source said about one address. Every field may be missing."""

    source: str
    country_code: str | None = None
    region: str | None = None
    city: str | None = None
    lat: float | None = None
    lon: float | None = None
    asn: int | None = None
    org: str | None = None

    @field_validator("country_code", mode="before")
    @classmethod
    def _country(cls, value: Any) -> str | None:
        return value.upper() if isinstance(value, str) and _COUNTRY.match(value.strip()) else None

    @field_validator("lat", "lon", mode="before")
    @classmethod
    def _coordinate(cls, value: Any) -> float | None:
        try:
            number = float(value)
        except (TypeError, ValueError):
            return None
        return number if math.isfinite(number) else None

    @field_validator("asn", mode="before")
    @classmethod
    def _asn(cls, value: Any) -> int | None:
        text = str(value or "").strip().upper().removeprefix("AS")
        return int(text) if text.isdigit() and 0 < int(text) < 2**32 else None

    @field_validator("region", "city", "org", mode="before")
    @classmethod
    def _text(cls, value: Any) -> str | None:
        return value.strip()[:200] or None if isinstance(value, str) else None

    def model_post_init(self, __context: Any) -> None:
        """Drop coordinates that are out of range, half-missing or the 0,0 'null island' placeholder."""
        ok = (
            self.lat is not None
            and self.lon is not None
            and -90 <= self.lat <= 90
            and -180 <= self.lon <= 180
            and not (self.lat == 0 and self.lon == 0)
        )
        if not ok:
            self.lat = self.lon = None


class AsnInfo(BaseModel):
    """Routing and registry context for an address."""

    asn: int | None = None
    prefix: str | None = None
    holder: str | None = None
    rir: str | None = None
    rdap_name: str | None = None
    country: str | None = None
    remarks: list[str] = []
    peeringdb_notes: str | None = None
    peeringdb_aka: str | None = None
    warnings: list[str] = []


class GeoVerdict(BaseModel):
    """The consensus location. It never holds a value that no source returned."""

    level: Level = "none"
    country_code: str | None = None
    city: str | None = None
    lat: float | None = None
    lon: float | None = None
    sources: list[str] = []
    agreeing: list[str] = []
    disagreeing: list[str] = []
    reasons: list[str] = []
    # True when sources answered but disagreed, so precision was dropped on purpose.
    lowered: bool = False

    def cap_at_country(self, reason: str) -> None:
        """Drop a city-level verdict to its country, for ranges (anycast, cloud, routers) where cities mislead."""
        if self.level == "city":
            self.level = "country"
            self.city = self.lat = self.lon = None
            self.reasons.append(reason)
