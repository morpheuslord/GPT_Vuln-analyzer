"""Offline stand-ins for the DNS client and the run context, shared by dns and subdomains tests."""

from __future__ import annotations

from gva.core.run import EventBus, RunContext
from gva.errors import ToolUnavailable
from gva.scope import Limits, Scope, ScopeGuard, ScopeRules
from gva.settings import LLMMode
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


# Documentation and test networks the tests use for addresses, plus 1.0.0.0/8 for 1.1.1.1-style samples.
TEST_NETS = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "1.0.0.0/8", "2001:db8::/32")


def make_guard(
    *domains: str,
    cidrs: tuple[str, ...] | None = None,
    rps: float = 10_000.0,
    ports: tuple[int, ...] = (),
    max_hosts: int = 256,
) -> ScopeGuard:
    """A real ScopeGuard allowing ``domains`` and ``cidrs`` (the test networks by default).

    The request rate is set very high so pacing never slows a test down; pass ``rps`` to test it.
    """
    return ScopeGuard(
        Scope(
            allow=ScopeRules(domains=list(domains), cidrs=list(cidrs or TEST_NETS), ports=list(ports)),
            limits=Limits(requests_per_second=rps, max_hosts=max_hosts),
        )
    )


class FakeContext(RunContext):
    """A real ``RunContext`` whose DNS lookups answer from a dict instead of the network.

    ``resolve`` is the real one, so name checks, ``check_resolved`` and the
    ``ToolUnavailable`` for a name with no address all behave as in a run.
    """

    def __init__(self, guard: ScopeGuard, addresses: dict[str, list[str]] | None = None) -> None:
        super().__init__(
            run_id="test",
            settings=None,  # type: ignore[arg-type]
            guard=guard,
            llm_mode=LLMMode.OFF,
            providers=[],
            events=EventBus(),
        )
        self.addresses = {k.lower(): v for k, v in (addresses or {}).items()}
        self.resolved: list[str] = []

    async def resolve(self, host: str) -> list[str]:
        self.resolved.append(host.lower().rstrip("."))
        return await super().resolve(host)

    async def _lookup(self, name: str) -> list[str]:  # type: ignore[override]
        ips = self.addresses.get(name.lower().rstrip("."), [])
        if not ips:
            raise ToolUnavailable(f"Could not resolve {name!r}: no A or AAAA records.")
        return list(ips)
