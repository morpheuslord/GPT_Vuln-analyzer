"""Gathers every DNS and HTTPS answer the dns checks need. The only place that does I/O."""

from __future__ import annotations

import asyncio
import ipaddress
import re
from typing import TYPE_CHECKING, Any

import dns.reversename
import httpx

from gva.core.progress import progress_of
from gva.errors import GVAError, ScopeViolation
from gva.tools.dns.client import DnsAnswer, DnsClient, RequestPacer
from gva.tools.dns.mailchecks import DkimCheck, DmarcCheck
from gva.tools.dns.models import DnsInput
from gva.tools.dns.observation import RECORD_TYPES, DnsObservation, MtaStsPolicy
from gva.tools.dns.spf import SpfParser

if TYPE_CHECKING:
    from gva.core.run import RunContext

FAILED = {"timeout", "servfail", "refused", "error"}
DNS_PORT = 53


class DnsCollector:
    """Runs all queries for one domain and returns a ``DnsObservation``.

    DNS failures are recorded as statuses and warnings, never raised, so one broken
    name server cannot hide the rest of the report.

    Scope works in three layers. The domain itself is checked by ``DnsTool.collect``
    before this class runs. Service names under it that start with an underscore
    (``_dmarc``, ``_mta-sts``, ``<selector>._domainkey``) are built only by ``_derived``
    from that checked domain and are asked through the recursive resolver; the scope
    guard refuses underscore labels as hosts, and it does not need to see them because
    they are records of the domain already allowed. Anything contacted directly (name
    server addresses for SOA/AXFR, the MTA-STS web host) goes through the guard itself.
    """

    MAX_NS = 10
    MAX_NAMES_KEPT = 100
    MAX_PTR = 5
    MAX_POLICY_BYTES = 64 * 1024
    CONCURRENCY = 10
    # The only prefixes this collector puts in front of the checked domain.
    _DERIVED_PREFIX = re.compile(r"(?:_dmarc|_mta-sts|[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?\._domainkey)")

    def __init__(self, client: DnsClient, ctx: RunContext, http: httpx.AsyncClient | None = None) -> None:
        self.client = client
        self.ctx = ctx
        self.http = http
        self._gate = asyncio.Semaphore(self.CONCURRENCY)
        self._pacer = RequestPacer.from_limits(ctx.guard.limits)
        self._domain = ""
        self.progress = progress_of(ctx)
        self._queries = 0
        self._statuses: dict[str, int] = {}
        self._names: dict[str, None] = {}

    async def collect(self, inputs: DnsInput) -> DnsObservation:
        domain = inputs.domain
        self._domain = domain
        obs = DnsObservation(domain=domain)
        await self._records(obs)
        await self._delegation(obs)
        await self.progress.stage(f"dns: following SPF for {domain}", domain=domain)
        await self._spf(obs)
        await self.progress.stage(f"dns: reading DMARC for {domain}", domain=domain)
        await self._dmarc(obs)
        if inputs.probe_dkim or inputs.dkim_selectors:
            await self._dkim(obs, inputs)
        if inputs.check_mta_sts:
            await self.progress.stage(f"dns: checking MTA-STS for {domain}", domain=domain)
            await self._mta_sts(obs)
        if inputs.zone_transfer:
            await self._axfr(obs)
        await self._ptr(obs)
        resolvers = getattr(self.client, "resolvers", None)  # a stand-in client may not have it
        obs.resolvers = list(resolvers()) if callable(resolvers) else []
        obs.queries = self._queries
        obs.answer_statuses = dict(self._statuses)
        obs.names_queried = list(self._names)
        await self.progress.stage(
            f"dns: {domain} done, {sum(len(v) for v in obs.records.values())} record(s)",
            domain=domain,
            records=sum(len(v) for v in obs.records.values()),
        )
        return obs

    def _derived(self, prefix: str) -> str:
        """A service record name under the already-checked domain, such as ``_dmarc.example.com``.

        This is the one place underscore names are made. The prefix must be one of the
        fixed shapes above, so nothing read from DNS can steer a query elsewhere.
        """
        if not self._domain or not self._DERIVED_PREFIX.fullmatch(prefix):
            raise ValueError(f"refusing to derive a query name from prefix {prefix!r}")
        return f"{prefix}.{self._domain}"

    def _in_zone(self, name: str) -> bool:
        return name == self._domain or name.endswith("." + self._domain)

    async def _ask(self, name: str, rtype: str) -> DnsAnswer:
        # Questions about the target's own zone end up at its name servers, so they share
        # the scope's request budget. Third-party names (SPF includes, report domains) do not.
        if self._in_zone(name.lower().rstrip(".")):
            await self._pacer.wait()
        async with self._gate:
            answer = await self.client.query(name, rtype)
        self._queries += 1
        self._statuses[answer.status] = self._statuses.get(answer.status, 0) + 1
        if len(self._names) < self.MAX_NAMES_KEPT:
            self._names.setdefault(name.lower().rstrip("."), None)
        return answer

    @staticmethod
    def _tidy(rtype: str, records: list[str]) -> list[str]:
        """Lowercase host names and drop trailing dots so later comparisons are exact."""
        if rtype == "NS":
            return [r.lower().rstrip(".") for r in records]
        if rtype == "MX":
            return [" ".join([*r.split()[:-1], r.split()[-1].lower().rstrip(".")]) for r in records if r.split()]
        return records

    async def _records(self, obs: DnsObservation) -> None:
        await self.progress.stage(
            f"dns: querying {len(RECORD_TYPES)} record types for {obs.domain}",
            domain=obs.domain,
            record_types=list(RECORD_TYPES),
        )
        async with self.progress.task("record types", total=len(RECORD_TYPES), unit="types") as task:

            async def one(rtype: str) -> DnsAnswer:
                answer = await self._ask(obs.domain, rtype)
                await task.advance(item=f"{rtype} {obs.domain}")
                return answer

            answers = await asyncio.gather(*(one(t) for t in RECORD_TYPES))
        for rtype, answer in zip(RECORD_TYPES, answers, strict=True):
            obs.statuses[rtype] = answer.status
            if answer.ok:
                obs.records[rtype] = self._tidy(rtype, answer.records)
            elif answer.status in FAILED:
                await self.progress.warning(
                    f"dns: {rtype} query for {obs.domain} failed ({answer.status})",
                    domain=obs.domain,
                    rtype=rtype,
                    status=answer.status,
                )
        if obs.statuses["A"] == "nxdomain" and obs.statuses["NS"] == "nxdomain":
            obs.warnings.append(f"{obs.domain} does not exist (NXDOMAIN)")

    def _direct_contact_allowed(self, obs: DnsObservation) -> bool:
        """Port 53 must be allowed before any name server is asked directly."""
        try:
            self.ctx.guard.check_port(DNS_PORT)
        except ScopeViolation:
            if "direct_ns_contact" not in obs.skipped:
                obs.skipped.append("direct_ns_contact")
                obs.warnings.append("port 53 is not allowed by the scope, so name servers were not asked directly")
            return False
        return True

    async def _delegation(self, obs: DnsObservation) -> None:
        limit = min(self.MAX_NS, self.ctx.guard.limits.max_hosts)
        direct = self._direct_contact_allowed(obs)
        servers = obs.of("NS")[:limit]
        if not servers:
            return
        await self.progress.stage(f"dns: checking {len(servers)} name server(s)", name_servers=len(servers))
        async with self.progress.task("name servers", total=len(servers), unit="servers") as task:
            for ns in servers:
                await self._name_server(obs, ns, direct)
                await task.advance(item=ns)

    async def _name_server(self, obs: DnsObservation, ns: str, direct: bool) -> None:
        """Resolve one name server, check it against the scope and ask whether it answers for the zone."""
        addresses: list[str] = []
        for rtype in ("A", "AAAA"):
            answer = await self._ask(ns, rtype)
            addresses += [a for a in answer.records if self._is_ip(a)]
        obs.ns_resolved[ns] = addresses
        if (await self._ask(ns, "CNAME")).ok:
            obs.ns_cname.append(ns)
        usable = []
        for ip in addresses:
            try:
                self.ctx.guard.check_resolved(ns, [ip])
            except ScopeViolation:
                obs.warnings.append(f"name server {ns} address is out of scope and was not contacted")
                continue
            usable.append(ip)
        if addresses and not usable:
            obs.ns_out_of_scope.append(ns)
        obs.ns_addresses[ns] = usable if direct else []
        if usable and direct:
            verdicts = []
            for ip in usable[:2]:
                await self._pacer.wait()
                verdicts.append(await self.client.is_authoritative(ip, obs.domain))
            obs.ns_authoritative[ns] = None if all(v is None for v in verdicts) else any(v for v in verdicts)
            if obs.ns_authoritative[ns] is None:
                await self.progress.warning(f"dns: name server {ns} did not answer", ns=ns)

    @staticmethod
    def _is_ip(text: str) -> bool:
        try:
            ipaddress.ip_address(text)
        except ValueError:
            return False
        return True

    async def _spf_follow(
        self,
        parser: SpfParser,
        kind: str,
        name: str,
        txt: dict[str, list[str] | None],
        hosts: dict[str, bool],
        nxt: list[tuple[str, str]],
        lookups: Any,
    ) -> None:
        """Look up one SPF target (an include/redirect TXT, or an a/mx host), within the fetch caps."""
        if kind == "txt":
            if name in txt or len(txt) >= SpfParser.MAX_FETCHES:
                return
            answer = await self._ask(name, "TXT")
            await lookups.advance(item=name)
            if answer.status == "nxdomain":
                txt[name] = None
            elif answer.status in {"ok", "noanswer"}:
                txt[name] = answer.records
                nxt += [(name, r) for r in parser.select(answer.records)[:1]]
            return
        key = f"{kind}:{name}"
        if key in hosts or len(hosts) >= SpfParser.MAX_FETCHES:
            return
        answer = await self._ask(name, "MX" if kind == "mx" else "A")
        if kind == "a" and not answer.ok:
            answer = await self._ask(name, "AAAA")
        await lookups.advance(item=name)
        if answer.status not in FAILED:
            hosts[key] = answer.ok

    async def _spf(self, obs: DnsObservation) -> None:
        parser = SpfParser()
        txt: dict[str, list[str] | None] = {}
        hosts: dict[str, bool] = {}
        top = parser.select(obs.of("TXT"))
        if obs.status_of("TXT") not in FAILED:
            txt[obs.domain] = obs.of("TXT")
        frontier = [(obs.domain, t) for t in top[:1]]
        lookups = self.progress.task("SPF lookups", unit="lookups")
        for _depth in range(SpfParser.MAX_DEPTH + 1):
            nxt: list[tuple[str, str]] = []
            for current, record in frontier:
                for kind, name in parser.targets(record, current):
                    await self._spf_follow(parser, kind, name, txt, hosts, nxt, lookups)
            if not nxt:
                break
            frontier = nxt
        if lookups.current:
            await lookups.done()
        obs.spf = {"txt": txt, "hosts": hosts}

    async def _dmarc(self, obs: DnsObservation) -> None:
        answer = await self._ask(self._derived("_dmarc"), "TXT")
        obs.dmarc_status = "ok" if answer.status in {"ok", "noanswer", "nxdomain"} else answer.status
        obs.dmarc_records = answer.records if answer.ok else []
        record = next((r for r in obs.dmarc_records if DmarcCheck.is_dmarc(r)), None)
        if record:
            for external in DmarcCheck.external_domains(record, obs.domain):
                # The report domain's own zone answers this; it is not the target and never contacted directly.
                auth = await self._ask(f"{obs.domain}._report._dmarc.{external}", "TXT")
                if auth.status in FAILED:
                    obs.dmarc_external[external] = None  # unknown, so no finding either way
                else:
                    obs.dmarc_external[external] = auth.ok and any(DmarcCheck.is_dmarc(r) for r in auth.records)

    async def _dkim(self, obs: DnsObservation, inputs: DnsInput) -> None:
        selectors = list(
            dict.fromkeys([*inputs.dkim_selectors, *(DkimCheck.COMMON_SELECTORS if inputs.probe_dkim else ())])
        )
        obs.dkim_probed = selectors
        await self.progress.stage(f"dns: probing {len(selectors)} DKIM selector(s)", selectors=len(selectors))
        async with self.progress.task("DKIM selectors", total=len(selectors), unit="selectors") as task:

            async def one(selector: str) -> DnsAnswer:
                answer = await self._ask(self._derived(f"{selector}._domainkey"), "TXT")
                await task.advance(item=selector)
                return answer

            answers = await asyncio.gather(*(one(s) for s in selectors))
        for selector, answer in zip(selectors, answers, strict=True):
            keys = [r for r in answer.records if "p=" in r.replace(" ", "").lower()]
            if answer.ok and keys:
                obs.dkim[selector] = keys

    async def _mta_sts(self, obs: DnsObservation) -> None:
        obs.mta_sts_checked = True
        answer = await self._ask(self._derived("_mta-sts"), "TXT")
        obs.mta_sts_txt = answer.records if answer.ok else []
        if not any(r.lower().replace(" ", "").startswith("v=stsv1") for r in obs.mta_sts_txt):
            return
        obs.mta_sts_policy = await self._policy(f"mta-sts.{obs.domain}")
        if obs.mta_sts_policy.skipped:
            obs.warnings.append(f"MTA-STS policy not fetched: {obs.mta_sts_policy.skipped}")
        elif obs.mta_sts_policy.error:
            await self.progress.warning(
                f"dns: MTA-STS policy fetch failed ({obs.mta_sts_policy.error})", error=obs.mta_sts_policy.error
            )

    async def _policy(self, host: str) -> MtaStsPolicy:
        """Fetch the policy file over HTTPS, only if the scope allows that web host."""
        url = f"https://{host}/.well-known/mta-sts.txt"
        try:
            self.ctx.guard.check_target(url)
            await self.ctx.resolve(host)
        except ScopeViolation:
            return MtaStsPolicy(skipped=f"{host} is outside the scope")
        except GVAError as exc:  # no address, or a name the resolver refuses
            return MtaStsPolicy(error=type(exc).__name__)
        await self._pacer.wait()
        client = self.http or httpx.AsyncClient(timeout=10.0, follow_redirects=False)
        try:
            async with client.stream("GET", url, follow_redirects=False) as response:
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) > self.MAX_POLICY_BYTES:
                        return MtaStsPolicy(status=response.status_code, error="policy larger than 64 KB")
                return MtaStsPolicy(
                    status=response.status_code,
                    content_type=response.headers.get("content-type"),
                    text=bytes(body).decode("utf-8", "replace") if response.status_code == 200 else None,
                )
        except httpx.HTTPError as exc:
            return MtaStsPolicy(error=type(exc).__name__)
        finally:
            if self.http is None:
                await client.aclose()

    async def _axfr(self, obs: DnsObservation) -> None:
        if not self._direct_contact_allowed(obs):
            return
        obs.axfr_attempted = True
        total = sum(len(ips) for ips in obs.ns_addresses.values())
        if not total:
            return
        await self.progress.stage(f"dns: trying zone transfers on {total} server address(es)", addresses=total)
        async with self.progress.task("zone transfers", total=total, unit="servers") as task:
            for ns, ips in obs.ns_addresses.items():
                for ip in ips:
                    await self._pacer.wait()
                    result = await self.client.axfr(ip, obs.domain)
                    obs.axfr.append({"ns": ns, "ip": ip, **result.model_dump()})
                    await task.advance(item=f"{ns} ({ip})")

    async def _ptr(self, obs: DnsObservation) -> None:
        addresses = [a for a in obs.of("A") if self._is_ip(a)][: self.MAX_PTR]
        if not addresses:
            return
        await self.progress.stage(f"dns: reverse lookups for {len(addresses)} address(es)", addresses=len(addresses))
        async with self.progress.task("PTR lookups", total=len(addresses), unit="addresses") as task:
            for ip in addresses:
                answer = await self._ask(str(dns.reversename.from_address(ip)).rstrip("."), "PTR")
                if answer.ok:
                    obs.ptr[ip] = [r.lower().rstrip(".") for r in answer.records]
                await task.advance(item=ip)
