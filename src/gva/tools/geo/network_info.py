"""Registry and routing context for an address: RDAP, RIPEstat (ASN and prefix) and PeeringDB."""

from __future__ import annotations

import asyncio
import ipaddress
from typing import Any

import httpx

from gva.tools.geo.models import AsnInfo
from gva.tools.geo.providers import MAX_BODY, GeoSourceError

TEXT_CAP = 500
MAX_REMARKS = 10


class NetworkInfoClient:
    """Asks public registries who runs an address. Each source may fail without sinking the others."""

    def __init__(self, client: httpx.AsyncClient, timeout: float = 15.0) -> None:
        self.client = client
        self.timeout = timeout

    async def _get_json(self, source: str, url: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        try:
            response = await self.client.get(url, params=params, timeout=self.timeout, follow_redirects=True)
        except httpx.TimeoutException:
            raise GeoSourceError(source, "timed out") from None
        except httpx.HTTPError as exc:
            raise GeoSourceError(source, f"network error ({type(exc).__name__})") from None
        if response.status_code >= 400:
            raise GeoSourceError(source, f"HTTP {response.status_code}")
        if len(response.content) > MAX_BODY:
            raise GeoSourceError(source, "reply too large")
        try:
            payload = response.json()
        except ValueError:
            raise GeoSourceError(source, "reply was not JSON") from None
        if not isinstance(payload, dict):
            raise GeoSourceError(source, "unexpected reply shape")
        return payload

    @staticmethod
    def _text(value: Any) -> str | None:
        return value.strip()[:TEXT_CAP] or None if isinstance(value, str) else None

    @staticmethod
    def _asn(value: Any) -> int | None:
        text = str(value or "").strip().upper().removeprefix("AS")
        return int(text) if text.isdigit() and 0 < int(text) < 2**32 else None

    async def rdap(self, ip: str) -> dict[str, Any]:
        """Registry record: network name, country, RIR and free-text remarks (all attacker-writable)."""
        data = await self._get_json("rdap", f"https://rdap.org/ip/{ip}")
        remarks: list[str] = []
        for remark in data.get("remarks") or []:
            lines = remark.get("description") if isinstance(remark, dict) else None
            for line in lines if isinstance(lines, list) else []:
                if (text := self._text(line)) and len(remarks) < MAX_REMARKS:
                    remarks.append(text)
        whois = self._text(data.get("port43")) or ""
        return {
            "name": self._text(data.get("name")),
            "country": self._text(data.get("country")),
            "rir": whois.removeprefix("whois.").split(".")[0] or None,
            "remarks": remarks,
        }

    async def ripestat(self, ip: str) -> dict[str, Any]:
        """Origin ASN, holder and announced prefix. A prefix that does not contain the address is discarded."""
        body = await self._get_json(
            "ripestat", "https://stat.ripe.net/data/prefix-overview/data.json", {"resource": ip}
        )
        found = body.get("data")
        data: dict[str, Any] = found if isinstance(found, dict) else {}
        listed = data.get("asns")
        asns: list[Any] = listed if isinstance(listed, list) else []
        first: dict[str, Any] = asns[0] if asns and isinstance(asns[0], dict) else {}
        prefix = data.get("resource")
        try:
            ok = isinstance(prefix, str) and ipaddress.ip_address(ip) in ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            ok = False
        return {
            "asn": self._asn(first.get("asn")),
            "holder": self._text(first.get("holder")),
            "prefix": prefix if ok else None,
        }

    async def peeringdb(self, asn: int) -> dict[str, Any]:
        """The network's own notes and aliases, where siblings are often named (free text, untrusted)."""
        body = await self._get_json("peeringdb", "https://www.peeringdb.com/api/net", {"asn": str(asn)})
        found = body.get("data")
        rows: list[Any] = found if isinstance(found, list) else []
        row: dict[str, Any] = rows[0] if rows and isinstance(rows[0], dict) else {}
        return {"notes": self._text(row.get("notes")), "aka": self._text(row.get("aka"))}

    async def lookup(self, ip: str, hint_asn: int | None = None) -> AsnInfo:
        """Combine all legs. Failures become warnings, never exceptions."""
        info = AsnInfo()
        rdap_leg: dict[str, Any] | BaseException
        stat_leg: dict[str, Any] | BaseException
        rdap_leg, stat_leg = await asyncio.gather(self.rdap(ip), self.ripestat(ip), return_exceptions=True)
        if isinstance(rdap_leg, GeoSourceError):
            info.warnings.append(str(rdap_leg))
        elif isinstance(rdap_leg, dict):
            info.rdap_name, info.country = rdap_leg["name"], rdap_leg["country"]
            info.rir, info.remarks = rdap_leg["rir"], rdap_leg["remarks"]
        if isinstance(stat_leg, GeoSourceError):
            info.warnings.append(str(stat_leg))
        elif isinstance(stat_leg, dict):
            info.asn, info.holder, info.prefix = stat_leg["asn"], stat_leg["holder"], stat_leg["prefix"]
        for failure in (rdap_leg, stat_leg):
            if isinstance(failure, BaseException) and not isinstance(failure, GeoSourceError):
                raise failure
        info.asn = info.asn or hint_asn
        if info.asn:
            try:
                pdb = await self.peeringdb(info.asn)
                info.peeringdb_notes, info.peeringdb_aka = pdb["notes"], pdb["aka"]
            except GeoSourceError as exc:
                info.warnings.append(str(exc))
        return info
