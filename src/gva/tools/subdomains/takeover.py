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

import httpx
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


class TakeoverMatch(BaseModel):
    """A confirmed fingerprint match for one host."""

    name: str
    service: str
    verdict: Verdict
    evidence: Literal["nxdomain", "http"]
    cname_target: str
    http_status: int | None = None
    excerpt: str = ""


class TakeoverProbe:
    """Fetches the front page of a host so a fingerprint body can be compared. GET only, never follows redirects."""

    MAX_BYTES = 64 * 1024

    def __init__(self, http: httpx.AsyncClient | None = None, timeout: float = 8.0) -> None:
        self.http = http
        self.timeout = timeout

    async def fetch(self, host: str) -> tuple[int | None, str]:
        """Return ``(status, body)`` for the first scheme that answers, or ``(None, "")``."""
        client = self.http or httpx.AsyncClient(timeout=self.timeout, follow_redirects=False)
        try:
            for scheme in ("https", "http"):
                try:
                    async with client.stream("GET", f"{scheme}://{host}/") as response:
                        body = b""
                        async for chunk in response.aiter_bytes():
                            body += chunk
                            if len(body) >= self.MAX_BYTES:
                                break
                        return response.status_code, body[: self.MAX_BYTES].decode("utf-8", "replace")
                except httpx.HTTPError:
                    continue
            return None, ""
        finally:
            if self.http is None:
                await client.aclose()


class TakeoverChecker:
    """Matches CNAME chains against the table. No fingerprint match means no takeover claim."""

    def __init__(self, table: FingerprintTable, probe: TakeoverProbe) -> None:
        self.table = table
        self.probe = probe

    async def check(self, name: str, cname_chain: list[str], target_status: str | None) -> TakeoverMatch | None:
        """Return the strongest match for ``name`` or ``None``. ``not_vulnerable`` services never match."""
        if not cname_chain:
            return None
        target = cname_chain[-1]
        candidates = [fp for hop in cname_chain for fp in self.table.find(hop)]
        seen: set[str] = set()
        status: int | None = None
        body = ""
        fetched = False
        best: TakeoverMatch | None = None
        for fp in candidates:
            if fp.service in seen or fp.verdict == "not_vulnerable":
                continue
            seen.add(fp.service)
            if fp.nxdomain and target_status == "nxdomain":
                match = TakeoverMatch(name=name, service=fp.service, verdict=fp.verdict, evidence="nxdomain", cname_target=target)
            elif fp.http_body or fp.http_status:
                if not fetched:
                    status, body = await self.probe.fetch(name)
                    fetched = True
                if not fp.matches_response(status, body):
                    continue
                match = TakeoverMatch(
                    name=name, service=fp.service, verdict=fp.verdict, evidence="http",
                    cname_target=target, http_status=status, excerpt=body[:500],
                )  # fmt: skip
            else:
                continue
            if best is None or (match.verdict == "vulnerable" and best.verdict != "vulnerable"):
                best = match
        return best
