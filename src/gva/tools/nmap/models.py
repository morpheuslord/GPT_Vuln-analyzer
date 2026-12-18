"""Inputs and result records for the nmap tool."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from gva.tools.nmap.ports import PortPlan
from gva.tools.nmap.profiles import PROFILES

_TARGET_RE = re.compile(r"^[A-Za-z0-9._:/\-\[\]%]+$")
_PORT_SPEC_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")


class NmapInputs(BaseModel):
    """What to scan and how. ``xml_file`` replays a recorded scan instead of running nmap."""

    model_config = ConfigDict(extra="forbid")

    target: str = Field(json_schema_extra={"primary": True})
    profile: int = 1
    ports: str | None = None
    timeout_s: int = Field(default=900, ge=1, le=86400)
    xml_file: Path | None = None

    @field_validator("target")
    @classmethod
    def _safe_target(cls, value: str) -> str:
        value = value.strip()
        if not value or len(value) > 253:
            raise ValueError("target must be 1-253 characters")
        if value.startswith("-") or not _TARGET_RE.match(value):
            raise ValueError("target must be a host name, address or CIDR, not an option")
        return value

    @field_validator("profile")
    @classmethod
    def _known_profile(cls, value: int) -> int:
        if value not in PROFILES:
            raise ValueError(f"unknown nmap profile {value}; choose 1-{max(PROFILES)}")
        return value

    @field_validator("ports")
    @classmethod
    def _valid_ports(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _PORT_SPEC_RE.match(value):
            raise ValueError("ports must look like 80,443,8000-8100")
        for part in value.split(","):
            low, _, high = part.partition("-")
            lo, hi = int(low), int(high or low)
            if not (1 <= lo <= 65535 and 1 <= hi <= 65535) or lo > hi:
                raise ValueError(f"port range out of bounds: {part}")
        return value

    def port_numbers(self) -> list[int]:
        """Every port named by ``ports``, for scope checks. Empty when none were given."""
        return PortPlan.expand(self.ports) if self.ports else []


class ScriptResult(BaseModel):
    """Output of one NSE script."""

    script_id: str
    output: str


class ServiceFinding(BaseModel):
    """One port as nmap saw it."""

    host: str
    port: int
    protocol: str
    state: str
    service: str | None = None
    product: str | None = None
    version: str | None = None
    extrainfo: str | None = None
    cpe: list[str] = []
    scripts: list[ScriptResult] = []
    raw_banner: str = ""

    @property
    def key(self) -> str:
        """Stable per-port identifier used in fact IDs and subjects."""
        return f"{self.host}:{self.protocol}/{self.port}"


class HostResult(BaseModel):
    """One scanned host."""

    address: str
    hostnames: list[str] = []
    status: str = "up"
    os_matches: list[str] = []
    services: list[ServiceFinding] = []
    # Ports nmap summarised instead of listing (``<extraports>``): state -> count, e.g. {"closed": 98}.
    extra_ports: dict[str, int] = {}


class ScanInfo(BaseModel):
    """One ``<scaninfo>`` line: the scan type, the protocol and how many ports it covered."""

    scan_type: str
    protocol: str
    services: int | None = None


class ScanResult(BaseModel):
    """A whole parsed nmap run."""

    hosts: list[HostResult] = []
    scanner_version: str | None = None
    args: str | None = None
    elapsed: float | None = None
    warnings: list[str] = []
    scan_info: list[ScanInfo] = []
    # From ``<runstats><hosts>``; None when the XML did not say.
    hosts_up: int | None = None
    hosts_down: int | None = None
    hosts_total: int | None = None


class CandidateCVE(BaseModel):
    """A CVE that might affect a service. A hint with a confidence, never a verdict."""

    cve_id: str
    cpe: str
    match_basis: Literal["cpe_exact", "cpe_range", "product_version"]
    confidence: float = Field(ge=0.0, le=1.0)
    backport_risk: Literal["low", "medium", "high"]
    kev: bool | None = None
    epss: float | None = None
