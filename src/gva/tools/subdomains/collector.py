"""Builds the candidate list, resolves it and probes for takeovers. The only I/O in the subdomains tool."""

from __future__ import annotations

from typing import TYPE_CHECKING

import httpx

from gva.core.progress import progress_of
from gva.errors import ScopeViolation
from gva.tools.dns.client import DnsClient, RequestPacer
from gva.tools.subdomains.models import Candidate, SubdomainsInput
from gva.tools.subdomains.observation import DanglingNs, HostRecord, SubdomainObservation
from gva.tools.subdomains.resolver import HostResolver, Resolution
from gva.tools.subdomains.sources import CrtShSource, LlmLabelSource, PermutationSource, SourceResult, WordlistSource
from gva.tools.subdomains.takeover import FingerprintTable, TakeoverChecker, TakeoverProbe

if TYPE_CHECKING:
    from gva.core.run import RunContext


class SubdomainCollector:
    """Runs one subdomain enumeration for one domain.

    Contact rules: crt.sh is the only outside service and it is passive. Every candidate
    is resolved through ``ctx.resolve`` (``check_resolved``) before anything else; only a
    name that resolved inside the scope and whose URL passes ``check_target`` is fetched
    over HTTP for a takeover fingerprint, and only a name server whose address passes
    ``check_resolved`` (with port 53 allowed) is asked directly. The scope's request rate
    paces all of it and its ``max_hosts`` caps how many hosts are contacted directly.
    """

    MAX_NS_CHECKED = 4
    DNS_PORT = 53

    def __init__(
        self,
        ctx: RunContext,
        client: DnsClient,
        http: httpx.AsyncClient | None = None,
        table: FingerprintTable | None = None,
    ) -> None:
        self.ctx = ctx
        self.client = client
        self.http = http
        self.table = table
        self._pacer = RequestPacer.from_limits(ctx.guard.limits)
        self.progress = progress_of(ctx)

    def _host_in_scope(self, name: str) -> bool:
        """True when the scope lets us talk to ``name`` itself (not just resolve it)."""
        try:
            self.ctx.guard.check_target(name)
        except ScopeViolation:
            return False
        return True

    async def gather_candidates(self, inputs: SubdomainsInput, obs: SubdomainObservation) -> list[Candidate]:
        """CT first, then wordlist, permutations of CT names, then LLM labels. Earlier origin wins on duplicates."""
        ordered: dict[str, Candidate] = {}
        domain = inputs.domain
        names = ["certificate transparency"] * inputs.use_ct + ["wordlist"] * inputs.use_wordlist
        names += ["permutations"] * inputs.permutations + ["suggested labels"]
        sources = self.progress.task("candidate sources", total=len(names), unit="sources")
        async with sources:

            async def add(source: str, result: SourceResult) -> None:
                obs.warnings.extend(result.warnings)
                for warning in result.warnings:
                    await self.progress.warning(f"subdomains: {warning}", source=source)
                before = len(ordered)
                obs.source_counts[source] = len(result.candidates)
                for candidate in result.candidates:
                    ordered.setdefault(candidate.name, candidate)
                await sources.advance(item=source, message=f"{len(ordered) - before} new name(s)")

            ct = SourceResult()
            if inputs.use_ct:
                await self.progress.stage(f"subdomains: querying certificate transparency (crt.sh) for {domain}")
                ct = await CrtShSource(self.http).names(domain)
                await add("certificate transparency", ct)
                obs.ct_names = [c.name for c in ct.candidates]
                obs.ct_wildcards = ct.wildcards
            else:
                obs.skipped.append("certificate_transparency")
            if inputs.use_wordlist:
                await self.progress.stage(f"subdomains: building wordlist candidates for {domain}")
                await add("wordlist", await WordlistSource(inputs.wordlist, inputs.max_candidates).names(domain))
            if inputs.permutations:
                await self.progress.stage(f"subdomains: permuting {len(obs.ct_names)} CT name(s)")
                await add("permutations", await PermutationSource(obs.ct_names, inputs.max_candidates).names(domain))
            known = set(ordered) | {n.lower() for n in inputs.previous_names}
            await add("suggested labels", await LlmLabelSource(inputs.llm_candidates, known).names(domain))
        candidates = list(ordered.values())[: inputs.max_candidates]
        await self.progress.stage(
            f"subdomains: {len(candidates)} candidate name(s) for {domain}", candidates=len(candidates)
        )
        return candidates

    async def _filter(
        self, resolutions: list[Resolution], wildcard: set[str], obs: SubdomainObservation
    ) -> list[Resolution]:
        confirmed: list[Resolution] = []
        for res in resolutions:
            if res.status == "out_of_scope":
                obs.out_of_scope.append(res.name)
            elif (
                res.status == "resolved"
                and wildcard
                and res.origin != "ct"
                and set(res.addresses) <= wildcard
                and not res.cname_chain
            ):
                res.wildcard = True
                obs.wildcard_dropped += 1
            elif res.status == "resolved" or res.cname_chain:
                confirmed.append(res)
            else:
                obs.unconfirmed += 1
        return confirmed

    async def _delegations(self, resolutions: list[Resolution], obs: SubdomainObservation) -> None:
        """Look for delegations to name servers that are missing (NXDOMAIN) or do not serve the zone."""
        try:
            self.ctx.guard.check_port(self.DNS_PORT)
            direct = True
        except ScopeViolation:
            direct = False
        budget = [self.ctx.guard.limits.max_hosts]
        total = sum(len(res.ns[: self.MAX_NS_CHECKED]) for res in resolutions)
        if total:
            await self.progress.stage(f"subdomains: checking {total} delegation(s) for dangling name servers")
            async with self.progress.task("delegation checks", total=total, unit="name servers") as task:
                for res in resolutions:
                    for ns in res.ns[: self.MAX_NS_CHECKED]:
                        await self._delegation(res, ns, direct, budget, obs)
                        await task.advance(item=f"{res.name} -> {ns}")
        if not direct:
            obs.skipped.append("direct_ns_contact")

    async def _delegation(
        self, res: Resolution, ns: str, direct: bool, budget: list[int], obs: SubdomainObservation
    ) -> None:
        """Check one delegation. ``budget`` holds the hosts still allowed to be asked directly."""
        answer = await self.client.query(ns, "A")
        if answer.status == "nxdomain":
            obs.dangling_ns.append(DanglingNs(name=res.name, ns=ns, reason="nxdomain"))
            return
        if not direct or budget[0] <= 0:
            return
        for ip in answer.records[:1]:
            try:
                self.ctx.guard.check_resolved(ns, [ip])
            except ScopeViolation:
                continue
            budget[0] -= 1
            await self._pacer.wait()
            verdict = await self.client.is_authoritative(ip, res.name)
            if verdict is False:
                obs.dangling_ns.append(DanglingNs(name=res.name, ns=ns, reason="lame"))
            elif verdict is None:
                await self.progress.warning(f"subdomains: name server {ns} did not answer for {res.name}")

    async def _takeovers(self, confirmed: list[Resolution], obs: SubdomainObservation) -> None:
        """Match fingerprints. HTTP is used only for in-scope, resolved hosts, at most ``max_hosts`` of them."""
        probe = TakeoverProbe(self.http, guard=self.ctx.guard, pacer=self._pacer)
        checker = TakeoverChecker(self.table or FingerprintTable.load(), probe)
        budget = self.ctx.guard.limits.max_hosts
        not_probed = 0
        await self.progress.stage(f"subdomains: checking {len(confirmed)} host(s) for takeover fingerprints")
        async with self.progress.task("takeover checks", total=len(confirmed), unit="hosts") as task:
            for res in confirmed:
                aliased = bool(res.cname_chain)
                may_probe = aliased and res.status == "resolved" and budget > 0 and self._host_in_scope(res.name)
                if aliased and not may_probe:
                    not_probed += 1
                if may_probe:
                    budget -= 1
                    obs.takeover_probed += 1
                unreachable = len(probe.unreachable)
                match = await checker.check(res.name, res.cname_chain, res.target_status, may_probe=may_probe)
                if match:
                    obs.takeovers.append(match)
                if len(probe.unreachable) > unreachable:
                    await self.progress.warning(f"subdomains: {res.name} did not answer over HTTP(S)", host=res.name)
                await task.advance(item=res.name)
        obs.takeover_checked = len(confirmed)
        obs.takeover_unreachable = len(set(probe.unreachable))
        if not_probed:
            obs.warnings.append(
                f"{not_probed} aliased host(s) were not fetched over HTTP (outside the scope's hosts, "
                "unresolved, or over the max_hosts limit); only DNS-based fingerprints were checked for them"
            )

    async def run(self, inputs: SubdomainsInput) -> SubdomainObservation:
        obs = SubdomainObservation(domain=inputs.domain, resolved=inputs.resolve)
        candidates = await self.gather_candidates(inputs, obs)
        obs.candidate_count = len(candidates)
        if not inputs.resolve:
            obs.skipped += ["resolution", "takeover"]
            return obs
        resolver = HostResolver(self.ctx, self.client)
        await self.progress.stage(f"subdomains: checking {inputs.domain} for wildcard DNS")
        wildcard = await resolver.wildcard_addresses(inputs.domain)
        obs.wildcard_addresses = sorted(wildcard)
        await self.progress.stage(f"subdomains: resolving {len(candidates)} name(s)", names=len(candidates))
        resolutions = await resolver.resolve_all(candidates)
        for res in resolutions:
            obs.resolve_counts[res.status] = obs.resolve_counts.get(res.status, 0) + 1
        failed = sum(1 for r in resolutions if r.status == "failed")
        if failed:
            await self.progress.warning(
                f"subdomains: {failed} name(s) could not be resolved (timeout or server failure)", failed=failed
            )
        confirmed = await self._filter(resolutions, wildcard, obs)
        await self.progress.stage(
            f"subdomains: {len(confirmed)} host(s) confirmed, {len(obs.out_of_scope)} out of scope",
            confirmed=len(confirmed),
            out_of_scope=len(obs.out_of_scope),
            wildcard_dropped=obs.wildcard_dropped,
        )
        obs.hosts = [
            HostRecord(
                name=r.name, origin=r.origin, status=r.status, addresses=r.addresses,
                cname_chain=r.cname_chain, target_status=r.target_status,
            )
            for r in confirmed
        ]  # fmt: skip
        if inputs.probe_takeover:
            await self._takeovers(confirmed, obs)
            await self._delegations(confirmed, obs)
        else:
            obs.skipped.append("takeover")
        return obs
