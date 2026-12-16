"""What GVA is allowed to touch: the scope file model and the guard that enforces it.

Every tool's ``collect`` and every workflow step goes through ``ScopeGuard`` before any
packet leaves the machine. A name that resolves to an address outside the scope is
refused after resolution, not only by its spelling.

Owned by Foundation Task 3. The data models here are complete; the guard and the
loaders raise ``NotImplementedError`` until Task 3 fills them in.
"""

from __future__ import annotations

from collections.abc import Sequence
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, IPvAnyNetwork, model_validator


class SafetyTier(StrEnum):
    """How much a tool touches its target.

    ``passive`` sends nothing to the target, ``safe_active`` makes benign contact
    (DNS, TCP connect, TLS handshake, HTTP GET), ``intrusive`` covers root scans,
    NSE vuln scripts and state-changing API tests.
    """

    PASSIVE = "passive"
    SAFE_ACTIVE = "safe_active"
    INTRUSIVE = "intrusive"

    @property
    def rank(self) -> int:
        """0 for passive, 1 for safe_active, 2 for intrusive, so tiers can be compared."""
        return {SafetyTier.PASSIVE: 0, SafetyTier.SAFE_ACTIVE: 1, SafetyTier.INTRUSIVE: 2}[self]


class PortRange(BaseModel):
    """An inclusive port range. Accepts ``443``, ``"443"`` or ``"1-1024"``.

    Ports must sit in 1-65535 and a range must not run backwards. ``Scope.from_file``
    turns the resulting validation error into ``ConfigError``.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    start: int = Field(ge=1, le=65535)
    end: int = Field(ge=1, le=65535)

    @model_validator(mode="before")
    @classmethod
    def _parse_shorthand(cls, value: Any) -> Any:
        # The scope file writes ports as 443 or "1-1024"; turn both into start/end.
        if isinstance(value, bool):
            raise ValueError("a port must be a number or a range like 1-1024")
        if isinstance(value, int):
            return {"start": value, "end": value}
        if isinstance(value, str):
            text = value.strip()
            low, sep, high = (part.strip() for part in text.partition("-"))
            # Only ASCII digits: str.isdigit() also accepts other scripts' digits and superscripts.
            if not (low.isascii() and low.isdigit()) or (sep and not (high.isascii() and high.isdigit())):
                raise ValueError(f"not a port or port range: {value!r}")
            return {"start": int(low), "end": int(high) if sep else int(low)}
        return value

    @model_validator(mode="after")
    def _not_reversed(self) -> PortRange:
        if self.start > self.end:
            raise ValueError(f"port range {self.start}-{self.end} runs backwards")
        return self

    def __contains__(self, port: object) -> bool:
        return isinstance(port, int) and self.start <= port <= self.end


class ScopeRules(BaseModel):
    """One side of a scope file (``allow`` or ``deny``): networks, domains, URLs and ports.

    Domain rules: ``"example.com"`` matches only the apex, ``"*.example.com"`` matches
    subdomains but not the apex. URL rules match by scheme, host and path prefix.
    Task 3 adds the load-time checks: IDNA and case normalisation of domains, and
    refusing IPv4 prefixes shorter than /8 or IPv6 shorter than /32 ("scope too broad").
    """

    model_config = ConfigDict(extra="forbid")

    cidrs: list[IPvAnyNetwork] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    urls: list[HttpUrl] = Field(default_factory=list)
    ports: list[PortRange] = Field(default_factory=list)


class SafetyPolicy(BaseModel):
    """What the scope owner allows beyond safe, benign contact.

    Intrusive tools need ``allow_intrusive`` here *and* the ``--allow-intrusive`` flag.
    State-changing API tests need ``allow_state_changing_api`` *and* ``non_production``.
    """

    model_config = ConfigDict(extra="forbid")

    allow_intrusive: bool = False
    allow_state_changing_api: bool = False
    non_production: bool = False


class Limits(BaseModel):
    """Rate and size limits every tool and workflow respects."""

    model_config = ConfigDict(extra="forbid")

    requests_per_second: float = Field(default=5, gt=0)
    max_hosts: int = Field(default=256, ge=1)


class Scope(BaseModel):
    """A whole scope file. Deny rules always beat allow rules."""

    model_config = ConfigDict(extra="forbid")

    allow: ScopeRules = Field(default_factory=ScopeRules)
    deny: ScopeRules = Field(default_factory=ScopeRules)
    safety: SafetyPolicy = Field(default_factory=SafetyPolicy)
    limits: Limits = Field(default_factory=Limits)

    @classmethod
    def from_file(cls, path: Path) -> Scope:
        """Load a YAML scope file with ``yaml.safe_load``.

        A missing file, invalid YAML or unknown keys raise ``ConfigError``.
        """
        raise NotImplementedError("Task 3")

    @classmethod
    def single_target(cls, target: str) -> Scope:
        """An implicit scope for one target given on the command line.

        It admits only that host (and its exact address when the target is an IP) and
        only the ``passive`` and ``safe_active`` tiers.
        """
        raise NotImplementedError("Task 3")

    @classmethod
    def passive_only(cls) -> Scope:
        """A scope that admits no target at all, for passive tools run without a scope file."""
        raise NotImplementedError("Task 3")


class Target(BaseModel):
    """A target string after ``ScopeGuard.check_target`` has parsed and accepted it."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Literal["ip", "cidr", "domain", "url"]
    value: str
    host: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)


class ScopeGuard:
    """Checks targets, resolved addresses, ports and safety tiers against a scope.

    Every check raises ``ScopeViolation`` naming the rule that refused it.
    """

    def __init__(self, scope: Scope, allow_intrusive_flag: bool = False) -> None:
        """Keep the scope and whether ``--allow-intrusive`` was passed."""
        raise NotImplementedError("Task 3")

    def check_target(self, target: str) -> Target:
        """Parse a target (IP, CIDR, domain or URL) and refuse it unless the scope allows it.

        Hostnames are IDNA-normalised, lowercased and have a trailing dot removed.
        Empty, whitespace-only, over-long or control-character targets are refused.
        """
        raise NotImplementedError("Task 3")

    def check_resolved(self, name: str, ips: Sequence[str]) -> None:
        """Refuse a name whose resolved addresses fall outside the scope (CNAME escape, DNS rebinding)."""
        raise NotImplementedError("Task 3")

    def check_tier(self, tier: SafetyTier) -> None:
        """Refuse a tier the scope does not allow. Intrusive needs both the flag and the policy."""
        raise NotImplementedError("Task 3")

    def check_port(self, port: int) -> None:
        """Refuse a port outside the allowed port ranges (no port rules means all ports allowed)."""
        raise NotImplementedError("Task 3")

    def check_state_changing(self) -> None:
        """Refuse state-changing API calls unless the policy allows them on a non-production target."""
        raise NotImplementedError("Task 3")
