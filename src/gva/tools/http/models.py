"""Input, response and shared result models for the HTTP tool."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, Field, HttpUrl, field_validator

from gva.core.evidence import DetFinding, Fact

ORIGIN = re.compile(r"^https?://[A-Za-z0-9.-]{1,253}(:\d{1,5})?$")


class HttpInput(BaseModel):
    """What the user hands to ``gva scan http``."""

    url: HttpUrl = Field(json_schema_extra={"primary": True})
    cors_probes: bool = True
    follow_redirects: int = Field(default=5, ge=0, le=10)
    timeout: float = Field(default=15, gt=0, le=120)
    max_body_bytes: int = Field(default=262_144, ge=1_024, le=5_000_000)
    extra_origins: list[str] = Field(default_factory=list, max_length=10)
    check_jsonp_hosts: bool = True
    response_type_hint: Literal["auto", "html", "json"] = "auto"

    @field_validator("extra_origins")
    @classmethod
    def _origins(cls, values: list[str]) -> list[str]:
        for value in values:
            if not ORIGIN.fullmatch(value):
                raise ValueError(f"not an origin (scheme://host[:port]): {value[:60]!r}")
        return values


class HttpResponseRecord(BaseModel):
    """One response, reduced to what the audit needs. Everything in it is attacker-controlled text."""

    url: str
    status: int
    http_version: str = ""
    headers: list[tuple[str, str]] = []
    set_cookies: list[str] = []
    body_excerpt: str = ""
    body_truncated: bool = False
    content_type: str = ""
    redirect_chain: list[str] = []
    blocked_redirect: str | None = None

    def header_values(self, name: str) -> list[str]:
        """All values of a header, case-insensitively, in the order received."""
        name = name.lower()
        return [value for key, value in self.headers if key == name]

    def first(self, name: str) -> str | None:
        values = self.header_values(name)
        return values[0] if values else None

    @property
    def kind(self) -> Literal["html", "json", "other"]:
        """Response type from Content-Type alone; the body is never sniffed."""
        ctype = self.content_type.lower()
        if "html" in ctype:
            return "html"
        if "json" in ctype:
            return "json"
        return "other"


@dataclass
class AuditResult:
    """Facts and findings from one auditor, merged into the report by ``HttpChecker``."""

    facts: list[Fact] = field(default_factory=list)
    findings: list[DetFinding] = field(default_factory=list)
    untrusted: dict[str, str] = field(default_factory=dict)
