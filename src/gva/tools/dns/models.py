"""Input model and domain-name cleaning shared by the dns and subdomains tools."""

from __future__ import annotations

import ipaddress
import re
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, field_validator
from pydantic.functional_validators import BeforeValidator

from gva.scope import ScopeRules

_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_SELECTOR = re.compile(r"[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?")


class DomainNormaliser:
    """Turns user text into a lowercase ASCII (A-label) domain, or refuses it.

    The IDNA step is the scope guard's own (``ScopeRules.normalise_host``), so the name we
    query is exactly the name the guard checked, and invisible or bidi characters are
    refused instead of being silently dropped.
    """

    @staticmethod
    def clean(value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError("domain must be text")
        text = value.strip()
        if not text.rstrip("."):
            raise ValueError("domain is empty")
        if any(ch.isspace() for ch in text) or any(ch in text for ch in "/:@\\"):
            raise ValueError(f"not a bare domain name: {value!r}")
        try:
            ipaddress.ip_address(text)
        except ValueError:
            pass
        else:
            raise ValueError("an IP address is not a domain")
        ascii_name = ScopeRules.normalise_host(text)
        labels = ascii_name.split(".")
        if len(labels) < 2 or not all(_LABEL.fullmatch(label) for label in labels):
            raise ValueError(f"not a valid domain name: {value!r}")
        return ascii_name

    @staticmethod
    def is_selector(value: str) -> bool:
        """DKIM selectors become DNS labels, so keep them strict and lowercase."""
        return isinstance(value, str) and bool(_SELECTOR.fullmatch(value))


DomainName = Annotated[str, BeforeValidator(DomainNormaliser.clean)]


class DnsInput(BaseModel):
    """What ``gva scan dns`` accepts."""

    model_config = ConfigDict(extra="forbid")

    domain: DomainName = Field(json_schema_extra={"primary": True})
    dkim_selectors: list[str] = Field(default_factory=list, max_length=50)
    probe_dkim: bool = True
    zone_transfer: bool = True
    check_mta_sts: bool = True

    @field_validator("dkim_selectors")
    @classmethod
    def _selectors_are_labels(cls, selectors: list[str]) -> list[str]:
        bad = [s for s in selectors if not DomainNormaliser.is_selector(s)]
        if bad:
            raise ValueError(f"invalid DKIM selector(s): {bad[:3]}")
        return selectors
