"""Builds the candidate list, resolves it and probes for takeovers. The only I/O in the subdomains tool."""

from __future__ import annotations

from typing import TYPE_CHECKING

import httpx

from gva.errors import ScopeViolation
from gva.tools.dns.client import DnsClient
from gva.tools.subdomains.models import Candidate, SubdomainsInput
from gva.tools.subdomains.observation import DanglingNs, HostRecord, SubdomainObservation
from gva.tools.subdomains.resolver import HostResolver, Resolution
from gva.tools.subdomains.sources import CrtShSource, LlmLabelSource, PermutationSource, SourceResult, WordlistSource
from gva.tools.subdomains.takeover import FingerprintTable, TakeoverChecker, TakeoverProbe

if TYPE_CHECKING:
    from gva.core.run import RunContext


class SubdomainCollector:
    """Runs one subdomain enumeration for one domain."""

    MAX_NS_CHECKED = 4

    def __init__(
        self, ctx: RunContext, client: DnsClient, http: httpx.AsyncClient | None = None, table: FingerprintTable | None = None
    ) -> None:
        self.ctx = ctx
        self.client = client
        self.http = http
        self.table = table

    async def gather_candidates(self, inputs: SubdomainsInput, obs: SubdomainObservation) -> list[Candidate]:
        """CT first, then wordlist, permutations of CT names, then LLM labels. Earlier origin wins on duplicates."""
        ordered: dict[str, Candidate] = {}

        def add(result: SourceResult) -> None:
            obs.warnings.extend(result.warnings)
            for candidate in result.candidates:
                ordered.setdefault(candidate.name, candidate)

        domain = inputs.domain
        ct = SourceResult()
        if inputs.use_ct:
            ct = await CrtShSource(self.http).names(domain)
            add(ct)
            obs.ct_names = [c.name for c in ct.candidates]
            obs.ct_wildcards = ct.wildcards
        else:
            obs.skipped.append("certificate_transparency")
        if inputs.use_wordlist:
            add(await WordlistSource(inputs.wordlist, inputs.max_candidates).names(domain))
        if inputs.permutations:
            add(await PermutationSource(obs.ct_names, inputs.max_candidates).names(domain))
        known = set(ordered) | {n.lower() for n in inputs.previous_names}
        add(await LlmLabelSource(inputs.llm_candidates, known).names(domain))
        return list(ordered.values())[: inputs.max_candidates]

    async def _filter(self, resolutions: list[Resolution], wildcard: set[str], obs: SubdomainObservation) -> list[Resolution]:
        confirmed: list[Resolution] = []
        for res in resolutions:
            if res.status == "out_of_scope":
                obs.out_of_scope.append(res.name)
            elif res.status == "resolved" and wildcard and res.origin != "ct" and set(res.addresses) <= wildcard and not res.cname_chain:
                res.wildcard = True
                obs.wildcard_dropped += 1
            elif res.status == "resolved" or res.cname_chain:
                confirmed.append(res)
            else:
                obs.unconfirmed += 1
        return confirmed

    async def _delegations(self, resolutions: list[Resolution], obs: SubdomainObservation) -> None:
        for res in resolutions:
            for ns in res.ns[: self.MAX_NS_CHECKED]:
                answer = await self.client.query(ns, "A")
                if answer.status == "nxdomain":
                    obs.dangling_ns.append(DanglingNs(name=res.name, ns=ns, reason="nxdomain"))
                    continue
                for ip in answer.records[:1]:
                    try:
                        self.ctx.guard.check_resolved(ns, [ip])
                    except ScopeViolation:
                        continue
                    if await self.client.is_authoritative(ip, res.name) is False:
                        obs.dangling_ns.append(DanglingNs(name=res.name, ns=ns, reason="lame"))

    async def run(self, inputs: SubdomainsInput) -> SubdomainObservation:
        obs = SubdomainObservation(domain=inputs.domain, resolved=inputs.resolve)
        candidates = await self.gather_candidates(inputs, obs)
        obs.candidate_count = len(candidates)
        if not inputs.resolve:
            obs.skipped += ["resolution", "takeover"]
            return obs
        resolver = HostResolver(self.ctx, self.client)
        wildcard = await resolver.wildcard_addresses(inputs.domain)
        obs.wildcard_addresses = sorted(wildcard)
        confirmed = await self._filter(await resolver.resolve_all(candidates), wildcard, obs)
        obs.hosts = [
            HostRecord(
                name=r.name, origin=r.origin, status=r.status, addresses=r.addresses,
                cname_chain=r.cname_chain, target_status=r.target_status,
            )
            for r in confirmed
        ]  # fmt: skip
        if inputs.probe_takeover:
            checker = TakeoverChecker(self.table or FingerprintTable.load(), TakeoverProbe(self.http))
            for res in confirmed:
                match = await checker.check(res.name, res.cname_chain, res.target_status)
                if match:
                    obs.takeovers.append(match)
            await self._delegations(confirmed, obs)
        else:
            obs.skipped.append("takeover")
        return obs
