"""What the subdomain collector saw, stored in ``RawObservation.data``."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from gva.tools.subdomains.takeover import TakeoverMatch


class HostRecord(BaseModel):
    """A name that DNS confirmed (it answered, or it is an alias to something)."""

    name: str
    origin: str
    status: Literal["resolved", "nxdomain", "noanswer", "failed", "out_of_scope"]
    addresses: list[str] = []
    cname_chain: list[str] = []
    target_status: str | None = None


class DanglingNs(BaseModel):
    """A delegation to a name server that does not exist or does not serve the zone."""

    name: str
    ns: str
    reason: Literal["nxdomain", "lame"]


class SubdomainObservation(BaseModel):
    """Everything the checks need. Unconfirmed guesses are counted, never listed as hosts."""

    domain: str
    resolved: bool = True
    candidate_count: int = 0
    ct_names: list[str] = Field(default_factory=list)
    ct_wildcards: list[str] = Field(default_factory=list)
    hosts: list[HostRecord] = Field(default_factory=list)
    wildcard_addresses: list[str] = Field(default_factory=list)
    wildcard_dropped: int = 0
    unconfirmed: int = 0
    out_of_scope: list[str] = Field(default_factory=list)
    takeovers: list[TakeoverMatch] = Field(default_factory=list)
    dangling_ns: list[DanglingNs] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    skipped: list[str] = Field(default_factory=list)
    # For the coverage record: names each source offered, how each resolution ended, and the
    # takeover pass (hosts checked, hosts fetched over HTTP, hosts that did not answer).
    source_counts: dict[str, int] = Field(default_factory=dict)
    resolve_counts: dict[str, int] = Field(default_factory=dict)
    takeover_checked: int = 0
    takeover_probed: int = 0
    takeover_unreachable: int = 0

    def untrusted(self) -> dict[str, str]:
        """HTTP body excerpts, keyed by the takeover fact that carries them."""
        return {f"sub:takeover:{m.name}": m.excerpt for m in self.takeovers if m.excerpt}
