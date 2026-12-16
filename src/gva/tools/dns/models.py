"""Input model and domain-name cleaning shared by the dns and subdomains tools."""

from __future__ import annotations

import ipaddress
import re
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field
from pydantic.functional_validators import BeforeValidator

_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_SELECTOR = re.compile(r"^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$")


class DomainNormaliser:
    """Turns user text into a lowercase ASCII (A-label) domain, or refuses it."""

    @staticmethod
    def clean(value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError("domain must be text")
        text = value.strip().rstrip(".").lower()
        if not text:
            raise ValueError("domain is empty")
        if any(ch.isspace() for ch in text) or "/" in text or ":" in text or "@" in text:
            raise ValueError(f"not a bare domain name: {value!r}")
        try:
            ipaddress.ip_address(text)
        except ValueError:
            pass
        else:
            raise ValueError("an IP address is not a domain")
        try:
            ascii_name = text.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValueError(f"cannot encode as an internationalised domain: {value!r}") from None
        if len(ascii_name) > 253:
            raise ValueError("domain is longer than 253 characters")
        labels = ascii_name.split(".")
        if len(labels) < 2 or not all(_LABEL.match(label) for label in labels):
            raise ValueError(f"not a valid domain name: {value!r}")
        return ascii_name

    @staticmethod
    def is_selector(value: str) -> bool:
        """DKIM selectors become DNS labels, so keep them strict and lowercase."""
        return bool(_SELECTOR.match(value))


DomainName = Annotated[str, BeforeValidator(DomainNormaliser.clean)]


class DnsInput(BaseModel):
    """What ``gva scan dns`` accepts."""

    model_config = ConfigDict(extra="forbid")

    domain: DomainName = Field(json_schema_extra={"primary": True})
    dkim_selectors: list[str] = Field(default_factory=list, max_length=50)
    probe_dkim: bool = True
    zone_transfer: bool = True
    check_mta_sts: bool = True

    def model_post_init(self, __context: Any) -> None:
        bad = [s for s in self.dkim_selectors if not DomainNormaliser.is_selector(s)]
        if bad:
            raise ValueError(f"invalid DKIM selector(s): {bad[:3]}")
