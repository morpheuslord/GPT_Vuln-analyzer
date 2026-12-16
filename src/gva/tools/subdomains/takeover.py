"""Takeover fingerprints (a vendored subset of can-i-take-over-xyz) and the matcher.

A takeover is only claimed when a service fingerprint matches: the CNAME must point at the
service and the HTTP answer (or an NXDOMAIN target) must show the resource is unclaimed.
GVA never claims a resource; it only reports the match.
"""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

Verdict = Literal["vulnerable", "edge_case", "not_vulnerable"]


class Fingerprint(BaseModel):
    """One service. ``http_body`` is a literal, case-insensitive substring (never a regex)."""

    model_config = ConfigDict(extra="forbid")

    service: str = Field(min_length=1)
    cnames: list[str] = Field(min_length=1)
    http_body: str | None = None
    http_status: int | None = Field(default=None, ge=100, le=599)
    nxdomain: bool = False
    verdict: Verdict
    source_url: str = Field(min_length=1)

    @model_validator(mode="after")
    def _needs_a_signal(self) -> Self:
        if self.verdict != "not_vulnerable" and not (self.http_body or self.http_status or self.nxdomain):
            raise ValueError(f"{self.service}: a fingerprint needs a body, a status or an NXDOMAIN signal")
        self.cnames = [c.lower().strip().lstrip(".") for c in self.cnames]
        return self

    def matches_cname(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        return any(host == c or host.endswith("." + c) for c in self.cnames)

    def matches_response(self, status: int | None, body: str) -> bool:
        """True when the answer looks like the service's "nothing here" page."""
        if self.http_body and self.http_body.lower() in body.lower():
            return self.http_status is None or status == self.http_status
        return bool(self.http_status and not self.http_body and status == self.http_status)


class FingerprintTable(BaseModel):
    """The whole vendored table."""

    model_config = ConfigDict(extra="forbid")

    source: str
    entries: list[Fingerprint]

    @classmethod
    def load(cls, path: Path | None = None) -> FingerprintTable:
        """Load the bundled table, or ``path`` (used by tests). Bad data raises ``ValueError``."""
        text = (
            path.read_text("utf-8")
            if path
            else resources.files("gva.data").joinpath("takeover_fingerprints.json").read_text("utf-8")
        )
        return cls.model_validate(json.loads(text))

    def find(self, cname_target: str) -> list[Fingerprint]:
        """Every fingerprint whose CNAME pattern matches the target."""
        return [fp for fp in self.entries if fp.matches_cname(cname_target)]
