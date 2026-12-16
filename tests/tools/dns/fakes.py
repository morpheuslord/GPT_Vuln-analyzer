"""Offline stand-ins for the DNS client and the run context, shared by dns and subdomains tests."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from typing import Any

from gva.errors import ScopeViolation
from gva.tools.dns.client import AxfrResult, DnsAnswer, DnsClient


class FakeDnsClient(DnsClient):
    """Answers from a dict: ``zone[name][rtype] = [records]``.

    A name missing from ``zone`` is NXDOMAIN, a known name without that type is
    NOANSWER, and ``failures[(name, rtype)]`` forces any other status.
    """

    def __init__(
        self,
        zone: dict[str, dict[str, list[str]]] | None = None,
        failures: dict[tuple[str, str], str] | None = None,
        axfr: dict[str, AxfrResult] | None = None,
        authenticated: set[str] | None = None,
        authoritative: dict[str, bool | None] | None = None,
    ) -> None:
        self.authoritative = authoritative or {}
        self.zone = {k.lower(): v for k, v in (zone or {}).items()}
        self.failures = failures or {}
        self.axfr_results = axfr or {}
        self.authenticated = authenticated or set()
        self.calls: list[tuple[str, str]] = []
        self.axfr_calls: list[tuple[str, str]] = []

    async def query(self, name: str, rtype: str) -> DnsAnswer:
        name = name.lower().rstrip(".")
        self.calls.append((name, rtype))
        if (name, rtype) in self.failures:
            return DnsAnswer(status=self.failures[(name, rtype)])  # type: ignore[arg-type]
        node = self.zone.get(name)
        if node is None:
            return DnsAnswer(status="nxdomain")
        if rtype not in node:
            return DnsAnswer(status="noanswer")
        return DnsAnswer(status="ok", records=list(node[rtype]), authenticated=name in self.authenticated)

    async def is_authoritative(self, server_ip: str, zone: str) -> bool | None:
        return self.authoritative.get(server_ip, True)

    async def axfr(self, server_ip: str, zone: str) -> AxfrResult:
        self.axfr_calls.append((server_ip, zone))
        return self.axfr_results.get(server_ip, AxfrResult(status="refused"))


class FakeGuard:
    """Same refusals as ScopeGuard (domain rules and address ranges) without the real stub."""

    def __init__(self, domains: tuple[str, ...], cidrs: tuple[str, ...]) -> None:
        self.domains = [d.lower() for d in domains]
        self.networks = [ipaddress.ip_network(c) for c in cidrs]

    def check_target(self, target: str) -> str:
        host = target.lower().rstrip(".")
        for rule in self.domains:
            if host == rule or (rule.startswith("*.") and host.endswith(rule[1:])):
                return host
        raise ScopeViolation(f"{target} is not in scope")

    def check_resolved(self, name: str, ips: Sequence[str]) -> None:
        for ip in ips:
            address = ipaddress.ip_address(ip)
            if not any(address in net for net in self.networks if net.version == address.version):
                raise ScopeViolation(f"{name} resolves to {ip}, outside the scope")


def make_guard(*domains: str, cidrs: tuple[str, ...] = ("0.0.0.0/0", "::/0")) -> FakeGuard:
    """A guard that allows the given domains and (by default) every address."""
    return FakeGuard(domains, cidrs)


class FakeContext:
    """The slice of RunContext the dns tools use: ``guard``, ``settings`` and ``resolve``."""

    def __init__(self, guard: FakeGuard, addresses: dict[str, list[str]] | None = None) -> None:
        self.guard = guard
        self.addresses = {k.lower(): v for k, v in (addresses or {}).items()}
        self.settings: Any = None
        self.resolved: list[str] = []

    async def resolve(self, host: str) -> list[str]:
        host = host.lower().rstrip(".")
        self.resolved.append(host)
        ips = self.addresses.get(host, [])
        self.guard.check_resolved(host, ips)
        return ips
