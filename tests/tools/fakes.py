"""Stand-ins for foundation pieces (scope guard, quarantine, standards) so tool tests stay offline."""

from __future__ import annotations

import re
import unicodedata
from types import SimpleNamespace
from typing import Any

from gva.core.evidence import DeterministicReport, DetFinding, EvidencePack
from gva.errors import ScopeViolation
from gva.scope import Limits, Target

DENY_RULES = {
    "TLS-OLD": re.compile(r"\b(enable|use|allow|support|keep|prefer)\b.{0,40}\b(ssl ?v?[23]|tls ?v?1\.[01])\b", re.I),
    "CIPHER-WEAK": re.compile(
        r"\b(enable|use|allow|support|keep|prefer)\b.{0,40}\b(rc4|3des|export|null cipher)\b", re.I
    ),
    "XXSS": re.compile(r"\b(set|add|use|enable)\b.{0,40}x-xss-protection:\s*1", re.I),
    "HPKP": re.compile(r"\b(set|add|use|enable)\b.{0,40}(public-key-pins|hpkp)", re.I),
    "EXPECT-CT": re.compile(r"\b(set|add|use|enable)\b.{0,40}expect-ct", re.I),
    "JWT-NONE": re.compile(r"\b(use|allow|accept|enable)\b.{0,40}alg(orithm)?[\"':\s]+none", re.I),
}


class FakeStandards:
    """Same surface as ``gva.intel.standards.Standards`` with a small deny-list."""

    version = "test"

    def deprecated_advice(self, text: str) -> list[str]:
        return [rule for rule, pattern in DENY_RULES.items() if pattern.search(text)]

    def known_rfc(self, number: int) -> bool:
        return number in {6797, 7519, 8725, 8996, 9325}

    def known_header(self, name: str) -> bool:
        return name.lower() in {
            "strict-transport-security",
            "content-security-policy",
            "x-content-type-options",
            "x-frame-options",
            "referrer-policy",
            "permissions-policy",
            "cross-origin-opener-policy",
            "cross-origin-resource-policy",
            "cross-origin-embedder-policy",
            "cache-control",
            "server",
            "x-powered-by",
            "content-type",
            "access-control-allow-origin",
            "access-control-allow-credentials",
            "vary",
            "set-cookie",
            "x-xss-protection",
            "expect-ct",
            "public-key-pins",
            "feature-policy",
            "x-aspnet-version",
            "access-control-allow-methods",
            "access-control-allow-headers",
            "content-security-policy-report-only",
        }


class FakeQuarantine:
    """Strips control characters and caps spans, like the real one at a very small scale."""

    def build(
        self, report: DeterministicReport, untrusted: dict[str, str], instructions: str
    ) -> tuple[EvidencePack, list[DetFinding]]:
        spans = {
            key: "".join(c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c)[0] != "C")[:2000]
            for key, text in untrusted.items()
        }
        pack = EvidencePack(
            tool=report.tool,
            subject=report.subject,
            facts=report.facts,
            spans=spans,
            pseudonyms={},
            instructions=instructions,
        )
        return pack, []


class FakeGuard:
    """Allows only the named hosts; records every check."""

    def __init__(self, allowed: set[str] | None = None) -> None:
        self.allowed = allowed
        # A very high rate so tests never wait; the real guard reads it from the scope file.
        self.limits = Limits(requests_per_second=1_000_000)
        self.scope = SimpleNamespace(limits=self.limits)
        self.checked: list[str] = []

    def check_target(self, target: str) -> Target:
        self.checked.append(target)
        host = re.sub(r"^[a-z]+://", "", target).split("/")[0]
        host = host.rsplit(":", 1)[0] if re.search(r":\d+$", host) and not host.endswith("]") else host
        host = host.strip("[]").lower()
        if self.allowed is not None and host not in self.allowed:
            raise ScopeViolation(f"{host} is out of scope")
        return Target(kind="domain", value=target, host=host)

    def check_port(self, port: int) -> None:
        return None


class FakeContext(SimpleNamespace):
    """The parts of ``RunContext`` a web tool uses: ``guard`` and ``resolve``."""

    def __init__(self, allowed: set[str] | None = None, addresses: dict[str, list[str]] | None = None) -> None:
        super().__init__(guard=FakeGuard(allowed), addresses=addresses or {}, limits_rps=0.0)

    async def resolve(self, host: str) -> list[str]:
        ips = self.addresses.get(host, ["93.184.216.34"])
        if any(ip.startswith("10.") for ip in ips) and self.guard.allowed is not None:
            raise ScopeViolation(f"{host} resolves outside scope")
        return ips


def make_raw(tool: str, subject: str, data: Any, untrusted: dict[str, str] | None = None) -> Any:
    from datetime import UTC, datetime

    from gva.core.tool import RawObservation

    return RawObservation(
        tool=tool,
        subject=subject,
        data=data,
        untrusted_strings=untrusted or {},
        collected_at=datetime(2026, 12, 16, tzinfo=UTC),
    )
