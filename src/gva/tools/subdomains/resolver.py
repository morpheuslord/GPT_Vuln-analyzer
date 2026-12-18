"""Resolving candidate names: addresses through the run context, CNAME chains, wildcards, delegation."""

from __future__ import annotations

import asyncio
import secrets
from typing import TYPE_CHECKING, Literal

import dns.exception
from pydantic import BaseModel

from gva.core.progress import progress_of
from gva.errors import GVAError, ScopeViolation
from gva.tools.dns.client import DnsClient, RequestPacer
from gva.tools.subdomains.models import Candidate

if TYPE_CHECKING:
    from gva.core.run import RunContext

Status = Literal["resolved", "nxdomain", "noanswer", "failed", "out_of_scope"]


class Resolution(BaseModel):
    """What DNS said about one name."""

    name: str
    origin: str = "wordlist"
    status: Status = "noanswer"
    addresses: list[str] = []
    cname_chain: list[str] = []
    target_status: str | None = None
    ns: list[str] = []
    wildcard: bool = False
    loop: bool = False


class HostResolver:
    """Resolves many names with a concurrency cap. Addresses always go through ``ctx.resolve``.

    ``ctx.resolve`` applies ``ScopeGuard.check_resolved``, so a name whose addresses fall
    outside the scope is marked ``out_of_scope`` and is never contacted afterwards. Each
    name waits on the scope's request rate before its questions go out.
    """

    MAX_HOPS = 8
    WILDCARD_PROBES = 3

    def __init__(self, ctx: RunContext, client: DnsClient, concurrency: int = 50) -> None:
        self.ctx = ctx
        self.client = client
        self._gate = asyncio.Semaphore(concurrency)
        self._pacer = RequestPacer.from_limits(ctx.guard.limits)

    async def resolve_all(self, candidates: list[Candidate]) -> list[Resolution]:
        async with progress_of(self.ctx).task("names resolved", total=len(candidates), unit="names") as task:

            async def one(candidate: Candidate) -> Resolution:
                async with self._gate:
                    result = await self.resolve(candidate.name)
                result.origin = candidate.origin
                await task.advance(item=candidate.name)
                return result

            return list(await asyncio.gather(*(one(c) for c in candidates)))

    async def resolve(self, name: str) -> Resolution:
        await self._pacer.wait()
        result = Resolution(name=name)
        await self._chain(result)
        final = result.cname_chain[-1] if result.cname_chain else name
        try:
            result.addresses = list(await self.ctx.resolve(name))
        except ScopeViolation:
            result.status = "out_of_scope"
            return result
        except (GVAError, dns.exception.DNSException, OSError):
            # ctx.resolve raises ToolUnavailable when a name has no A/AAAA records and
            # ConfigError for a name it refuses; both just mean "no usable address" here.
            result.addresses = []
        if result.addresses:
            result.status = "resolved"
        else:
            answer = await self.client.query(final, "A")
            result.target_status = answer.status
            result.status = (
                "nxdomain" if answer.status == "nxdomain"
                else "noanswer" if answer.status == "noanswer"
                else "failed"
            )  # fmt: skip
        if result.addresses or result.cname_chain:
            ns = await self.client.query(name, "NS")
            result.ns = [r.lower().rstrip(".") for r in ns.records] if ns.ok else []
        return result

    async def _chain(self, result: Resolution) -> None:
        current = result.name
        for _ in range(self.MAX_HOPS):
            answer = await self.client.query(current, "CNAME")
            if not answer.ok:
                return
            target = answer.records[0].lower().rstrip(".")
            if target == result.name or target in result.cname_chain:
                result.loop = True
                return
            result.cname_chain.append(target)
            current = target

    async def wildcard_addresses(self, domain: str) -> set[str]:
        """Addresses that random, surely-unused labels resolve to. Empty means no wildcard."""
        found: set[str] = set()
        for _ in range(self.WILDCARD_PROBES):
            probe = await self.resolve(f"{secrets.token_hex(8)}.{domain}")
            if probe.status == "resolved":
                found.update(probe.addresses)
        return found
