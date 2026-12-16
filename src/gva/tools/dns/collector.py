"""Gathers every DNS and HTTPS answer the dns checks need. The only place that does I/O."""

from __future__ import annotations

import asyncio
import ipaddress
from typing import TYPE_CHECKING

import dns.reversename
import httpx

from gva.errors import ScopeViolation
from gva.tools.dns.client import DnsClient
from gva.tools.dns.mailchecks import DkimCheck, DmarcCheck
from gva.tools.dns.models import DnsInput
from gva.tools.dns.observation import RECORD_TYPES, DnsObservation, MtaStsPolicy
from gva.tools.dns.spf import SpfParser

if TYPE_CHECKING:
    from gva.core.run import RunContext

FAILED = {"timeout", "servfail", "refused", "error"}


class DnsCollector:
    """Runs all queries for one domain and returns a ``DnsObservation``.

    DNS failures are recorded as statuses and warnings, never raised, so one broken
    name server cannot hide the rest of the report.
    """

    MAX_NS = 10
    MAX_PTR = 5
    MAX_POLICY_BYTES = 64 * 1024
    CONCURRENCY = 10

    def __init__(self, client: DnsClient, ctx: RunContext, http: httpx.AsyncClient | None = None) -> None:
        self.client = client
        self.ctx = ctx
        self.http = http
        self._gate = asyncio.Semaphore(self.CONCURRENCY)

    async def collect(self, inputs: DnsInput) -> DnsObservation:
        domain = inputs.domain
        obs = DnsObservation(domain=domain)
        await self._records(obs)
        await self._delegation(obs)
        await self._spf(obs)
        await self._dmarc(obs)
        if inputs.probe_dkim or inputs.dkim_selectors:
            await self._dkim(obs, inputs)
        if inputs.check_mta_sts:
            await self._mta_sts(obs)
        if inputs.zone_transfer:
            await self._axfr(obs)
        await self._ptr(obs)
        return obs

    async def _ask(self, name: str, rtype: str):
        async with self._gate:
            return await self.client.query(name, rtype)

    @staticmethod
    def _tidy(rtype: str, records: list[str]) -> list[str]:
        """Lowercase host names and drop trailing dots so later comparisons are exact."""
        if rtype == "NS":
            return [r.lower().rstrip(".") for r in records]
        if rtype == "MX":
            return [" ".join([*r.split()[:-1], r.split()[-1].lower().rstrip(".")]) for r in records if r.split()]
        return records

    async def _records(self, obs: DnsObservation) -> None:
        answers = await asyncio.gather(*(self._ask(obs.domain, t) for t in RECORD_TYPES))
        for rtype, answer in zip(RECORD_TYPES, answers, strict=True):
            obs.statuses[rtype] = answer.status
            if answer.ok:
                obs.records[rtype] = self._tidy(rtype, answer.records)
        if obs.statuses["A"] == "nxdomain" and obs.statuses["NS"] == "nxdomain":
            obs.warnings.append(f"{obs.domain} does not exist (NXDOMAIN)")

    async def _delegation(self, obs: DnsObservation) -> None:
        for ns in obs.of("NS")[: self.MAX_NS]:
            addresses: list[str] = []
            for rtype in ("A", "AAAA"):
                answer = await self._ask(ns, rtype)
                addresses += [a for a in answer.records if self._is_ip(a)]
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
            obs.ns_addresses[ns] = usable
            if usable:
                verdicts = [await self.client.is_authoritative(ip, obs.domain) for ip in usable[:2]]
                obs.ns_authoritative[ns] = None if all(v is None for v in verdicts) else any(v for v in verdicts)

    @staticmethod
    def _is_ip(text: str) -> bool:
        try:
            ipaddress.ip_address(text)
        except ValueError:
            return False
        return True

    async def _spf(self, obs: DnsObservation) -> None:
        parser = SpfParser()
        txt: dict[str, list[str] | None] = {}
        hosts: dict[str, bool] = {}
        top = parser.select(obs.of("TXT"))
        txt[obs.domain] = obs.of("TXT") if obs.status_of("TXT") not in FAILED else None
        if obs.status_of("TXT") in FAILED:
            txt.pop(obs.domain)
        frontier = [(obs.domain, t) for t in top[:1]]
        for _depth in range(SpfParser.MAX_DEPTH + 1):
            nxt: list[tuple[str, str]] = []
            for current, record in frontier:
                for kind, name in parser.targets(record, current):
                    if kind == "txt":
                        if name in txt or len(txt) >= SpfParser.MAX_FETCHES:
                            continue
                        answer = await self._ask(name, "TXT")
                        if answer.status == "nxdomain":
                            txt[name] = None
                        elif answer.status == "ok" or answer.status == "noanswer":
                            txt[name] = answer.records
                            nxt += [(name, r) for r in parser.select(answer.records)[:1]]
                    else:
                        key = f"{kind}:{name}"
                        if key not in hosts and len(hosts) < SpfParser.MAX_FETCHES:
                            rtype = "MX" if kind == "mx" else "A"
                            answer = await self._ask(name, rtype)
                            if kind == "a" and not answer.ok:
                                answer = await self._ask(name, "AAAA")
                            if answer.status not in FAILED:
                                hosts[key] = answer.ok
            if not nxt:
                break
            frontier = nxt
        obs.spf = {"txt": txt, "hosts": hosts}

    async def _dmarc(self, obs: DnsObservation) -> None:
        answer = await self._ask(f"_dmarc.{obs.domain}", "TXT")
        obs.dmarc_status = "ok" if answer.status in {"ok", "noanswer", "nxdomain"} else answer.status
        obs.dmarc_records = answer.records if answer.ok else []
        record = next((r for r in obs.dmarc_records if DmarcCheck.is_dmarc(r)), None)
        if record:
            for external in DmarcCheck.external_domains(record, obs.domain):
                auth = await self._ask(f"{obs.domain}._report._dmarc.{external}", "TXT")
                obs.dmarc_external[external] = auth.ok and any(DmarcCheck.is_dmarc(r) for r in auth.records)

    async def _dkim(self, obs: DnsObservation, inputs: DnsInput) -> None:
        selectors = list(dict.fromkeys([*inputs.dkim_selectors, *(DkimCheck.COMMON_SELECTORS if inputs.probe_dkim else ())]))
        obs.dkim_probed = selectors
        answers = await asyncio.gather(*(self._ask(f"{s}._domainkey.{obs.domain}", "TXT") for s in selectors))
        for selector, answer in zip(selectors, answers, strict=True):
            keys = [r for r in answer.records if "p=" in r.replace(" ", "").lower()]
            if answer.ok and keys:
                obs.dkim[selector] = keys

    async def _mta_sts(self, obs: DnsObservation) -> None:
        obs.mta_sts_checked = True
        answer = await self._ask(f"_mta-sts.{obs.domain}", "TXT")
        obs.mta_sts_txt = answer.records if answer.ok else []
        if not any(r.lower().replace(" ", "").startswith("v=stsv1") for r in obs.mta_sts_txt):
            return
        obs.mta_sts_policy = await self._policy(f"mta-sts.{obs.domain}")

    async def _policy(self, host: str) -> MtaStsPolicy:
        try:
            await self.ctx.resolve(host)
        except ScopeViolation:
            return MtaStsPolicy(error="policy host is out of scope")
        client = self.http or httpx.AsyncClient(timeout=10.0, follow_redirects=False)
        try:
            async with client.stream("GET", f"https://{host}/.well-known/mta-sts.txt") as response:
                body = b""
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) > self.MAX_POLICY_BYTES:
                        return MtaStsPolicy(status=response.status_code, error="policy larger than 64 KB")
                return MtaStsPolicy(
                    status=response.status_code,
                    content_type=response.headers.get("content-type"),
                    text=body.decode("utf-8", "replace") if response.status_code == 200 else None,
                )
        except httpx.HTTPError as exc:
            return MtaStsPolicy(error=type(exc).__name__)
        finally:
            if self.http is None:
                await client.aclose()

    async def _axfr(self, obs: DnsObservation) -> None:
        obs.axfr_attempted = True
        for ns, ips in obs.ns_addresses.items():
            for ip in ips:
                result = await self.client.axfr(ip, obs.domain)
                obs.axfr.append({"ns": ns, "ip": ip, **result.model_dump()})

    async def _ptr(self, obs: DnsObservation) -> None:
        for ip in [a for a in obs.of("A") if self._is_ip(a)][: self.MAX_PTR]:
            answer = await self._ask(str(dns.reversename.from_address(ip)).rstrip("."), "PTR")
            if answer.ok:
                obs.ptr[ip] = [r.lower().rstrip(".") for r in answer.records]
