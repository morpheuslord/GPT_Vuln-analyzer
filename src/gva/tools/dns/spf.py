"""SPF record parsing and lookup counting (RFC 7208).

Pure code: the collector fetches the TXT records of every ``include`` and ``redirect``
target into a plain dict, and ``SpfParser.evaluate`` walks that dict. Nothing here
touches the network, so the lookup count is exactly reproducible.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from pydantic import BaseModel, Field

_TERM = re.compile(r"^([+\-~?])?([a-z0-9]+)(?:[:=](.*))?$", re.IGNORECASE)
_MODIFIER = re.compile(r"^([a-z][a-z0-9_.-]*)=(.*)$", re.IGNORECASE)
_LOOKUP_MECHANISMS = {"include", "a", "mx", "ptr", "exists"}
_PLAIN_MECHANISMS = {"all", "ip4", "ip6"}


class SpfTerm(BaseModel):
    """One mechanism or modifier of a record."""

    qualifier: str = "+"
    name: str
    value: str = ""
    is_modifier: bool = False


class SpfRecord(BaseModel):
    """A parsed record plus any syntax problems found while parsing."""

    text: str
    terms: list[SpfTerm] = []
    errors: list[str] = []


class SpfAnalysis(BaseModel):
    """What the walk over a domain's SPF tree found. All numbers come from code."""

    present: bool = False
    multiple_records: bool = False
    records: list[str] = []
    lookups: int = 0
    void_lookups: int = 0
    ip4_addresses: int = 0
    ip6_addresses: int = 0
    all_qualifier: str | None = None
    uses_ptr: bool = False
    includes: list[str] = []
    errors: list[str] = []
    truncated: bool = False
    loop: bool = False
    third_party_domains: list[str] = Field(default_factory=list)

    @property
    def over_limit(self) -> bool:
        return self.lookups > SpfParser.MAX_LOOKUPS


class SpfParser:
    """Parses SPF records and counts DNS lookups across the include tree."""

    MAX_LOOKUPS = 10
    MAX_VOIDS = 2
    MAX_DEPTH = 10
    MAX_FETCHES = 50
    MAX_TERMS = 200

    @staticmethod
    def is_spf(text: str) -> bool:
        lowered = text.strip().lower()
        return lowered == "v=spf1" or lowered.startswith("v=spf1 ")

    def parse(self, text: str) -> SpfRecord:
        record = SpfRecord(text=text)
        for token in text.split()[1 : self.MAX_TERMS + 1]:
            modifier = _MODIFIER.match(token)
            if modifier:
                record.terms.append(SpfTerm(name=modifier.group(1).lower(), value=modifier.group(2), is_modifier=True))
                continue
            match = _TERM.match(token)
            if not match:
                record.errors.append(f"unparseable term: {token[:40]!r}")
                continue
            qualifier, name, value = match.group(1) or "+", match.group(2).lower(), match.group(3) or ""
            if name not in _LOOKUP_MECHANISMS | _PLAIN_MECHANISMS:
                record.errors.append(f"unknown mechanism: {name[:30]!r}")
                continue
            if name in {"include", "exists"} and not value:
                record.errors.append(f"{name} needs a domain")
                continue
            if name in {"ip4", "ip6"} and not self._valid_network(name, value):
                record.errors.append(f"invalid {name} network: {value[:50]!r}")
                continue
            record.terms.append(SpfTerm(qualifier=qualifier, name=name, value=value))
        return record

    @staticmethod
    def _valid_network(kind: str, value: str) -> bool:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False
        return network.version == (4 if kind == "ip4" else 6)

    @staticmethod
    def _host_of(term: SpfTerm, current: str) -> str:
        """The domain an ``a`` or ``mx`` term points at (its CIDR suffix removed)."""
        spec = term.value.split("/")[0]
        return (spec or current).lower().rstrip(".")

    def targets(self, text: str, current: str) -> list[tuple[str, str]]:
        """Lookups the collector must make for this record: ``("txt"|"a"|"mx", domain)``."""
        wanted: list[tuple[str, str]] = []
        for term in self.parse(text).terms:
            if term.name in {"include", "redirect"} and term.value and "%" not in term.value:
                wanted.append(("txt", term.value.lower().rstrip(".")))
            elif term.name in {"a", "mx"}:
                wanted.append((term.name, self._host_of(term, current)))
        return wanted

    def select(self, txt_records: list[str] | None) -> list[str]:
        return [t for t in (txt_records or []) if self.is_spf(t)]

    def evaluate(self, domain: str, data: dict[str, Any]) -> SpfAnalysis:
        """Walk the include tree of ``domain`` using only what the collector stored.

        ``data`` is ``{"txt": {domain: [records] | None}, "hosts": {"a:dom": bool}}``.
        """
        analysis = SpfAnalysis()
        self._walk(domain.lower(), data, analysis, [], top=True)
        analysis.includes = sorted(set(analysis.includes))
        analysis.third_party_domains = analysis.includes
        return analysis

    def _walk(self, domain: str, data: dict[str, Any], out: SpfAnalysis, stack: list[str], top: bool) -> str | None:
        if domain in stack:
            out.loop = True
            out.errors.append(f"include loop at {domain}")
            return None
        if len(stack) >= self.MAX_DEPTH:
            out.truncated = True
            out.errors.append("include tree deeper than 10 levels")
            return None
        txt = data.get("txt", {})
        if domain not in txt:
            out.truncated = True
            return None
        found = self.select(txt[domain])
        if top:
            out.present = bool(found)
            out.multiple_records = len(found) > 1
            out.records = found[:3]
        if not found:
            if not top:
                out.errors.append(f"{domain} has no SPF record")
            return None
        if len(found) > 1:
            if not top:
                out.errors.append(f"{domain} publishes several SPF records")
            return None
        record = self.parse(found[0])
        out.errors.extend(record.errors)
        qualifier: str | None = None
        has_all = any(t.name == "all" for t in record.terms)
        for term in record.terms:
            self._apply(term, domain, data, out, stack, has_all)
            if term.name == "all":
                qualifier = term.qualifier
        redirect = next((t for t in record.terms if t.name == "redirect"), None)
        if redirect and not has_all:
            qualifier = self._follow(redirect, domain, data, out, stack)
            if top:
                out.all_qualifier = qualifier
            return qualifier
        if top:
            out.all_qualifier = qualifier
        return qualifier

    def _apply(
        self, term: SpfTerm, domain: str, data: dict[str, Any], out: SpfAnalysis, stack: list[str], has_all: bool
    ) -> None:
        if term.name in {"ip4", "ip6"}:
            size = ipaddress.ip_network(term.value, strict=False).num_addresses
            if term.name == "ip4":
                out.ip4_addresses += size
            else:
                out.ip6_addresses += size
            return
        if term.name == "redirect":
            if has_all:
                return
            out.lookups += 1
            return
        if term.name not in _LOOKUP_MECHANISMS:
            return
        out.lookups += 1
        if term.name == "ptr":
            out.uses_ptr = True
        elif term.name in {"a", "mx"}:
            host = self._host_of(term, domain)
            if data.get("hosts", {}).get(f"{term.name}:{host}") is False:
                out.void_lookups += 1
        elif term.name == "include":
            self._follow(term, domain, data, out, stack)

    def _follow(
        self, term: SpfTerm, domain: str, data: dict[str, Any], out: SpfAnalysis, stack: list[str]
    ) -> str | None:
        target = term.value.lower().rstrip(".")
        if not target or "%" in target:
            return None
        out.includes.append(target)
        if len(data.get("txt", {})) > self.MAX_FETCHES:
            out.truncated = True
            return None
        if target in data.get("txt", {}) and data["txt"][target] is None:
            out.void_lookups += 1
            out.errors.append(f"{target} does not exist")
            return None
        return self._walk(target, data, out, [*stack, domain], top=False)
