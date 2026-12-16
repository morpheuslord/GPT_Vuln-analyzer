"""The three geo sources: ipgeolocation.io, InternetData and IP2Location.io."""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from collections.abc import Mapping
from typing import Any, ClassVar

import httpx

from gva.errors import GVAError
from gva.tools.geo.models import GeoReading

MAX_BODY = 1024 * 1024


class GeoSourceError(GVAError):
    """One geo source failed (quota, bad key, outage, junk reply). Never carries a URL or key."""

    def __init__(self, source: str, reason: str) -> None:
        super().__init__(f"{source}: {reason}")
        self.source = source
        self.reason = reason


class GeoProvider(ABC):
    """One geolocation web API."""

    name: ClassVar[str]
    timeout: ClassVar[float] = 15.0

    def __init__(self, api_key: str | None = None) -> None:
        self.api_key = api_key

    @abstractmethod
    def request(self, ip: str) -> tuple[str, dict[str, str]]:
        """The URL and query parameters for one lookup."""

    @abstractmethod
    def parse(self, payload: dict[str, Any]) -> GeoReading:
        """Turn the JSON reply into a reading."""

    async def lookup(self, ip: str, client: httpx.AsyncClient) -> GeoReading:
        """Query the source. Every failure becomes a ``GeoSourceError`` with a safe message."""
        url, params = self.request(ip)
        try:
            response = await client.get(url, params=params, timeout=self.timeout)
        except httpx.TimeoutException:
            raise GeoSourceError(self.name, "timed out") from None
        except httpx.HTTPError as exc:
            raise GeoSourceError(self.name, f"network error ({type(exc).__name__})") from None
        status = response.status_code
        if status == 429:
            raise GeoSourceError(self.name, "quota exceeded (HTTP 429)")
        if status in (401, 403):
            raise GeoSourceError(self.name, f"key rejected (HTTP {status})")
        if status >= 400:
            raise GeoSourceError(self.name, f"HTTP {status}")
        if len(response.content) > MAX_BODY:
            raise GeoSourceError(self.name, "reply too large")
        try:
            payload = response.json()
        except ValueError:
            raise GeoSourceError(self.name, "reply was not JSON") from None
        if not isinstance(payload, dict):
            raise GeoSourceError(self.name, "unexpected reply shape")
        return self.parse(payload)

    @staticmethod
    def pick(payload: Mapping[str, Any], *names: str) -> Any:
        """First present, non-empty value among the given key names."""
        return next((payload[n] for n in names if payload.get(n) not in (None, "")), None)

    @classmethod
    def available(cls, env: Mapping[str, str] | None = None) -> list[GeoProvider]:
        """Every usable provider. The keyless ones are always included; keyed ones need their key."""
        env = os.environ if env is None else env
        providers: list[GeoProvider] = [InternetDataProvider(), Ip2LocationProvider(env.get("IP2LOCATION_API_KEY"))]
        if env.get("GEOIP_API_KEY"):
            providers.insert(0, IpGeolocationProvider(env["GEOIP_API_KEY"]))
        return providers


class IpGeolocationProvider(GeoProvider):
    """ipgeolocation.io. Needs an API key."""

    name = "ipgeolocation"

    def request(self, ip: str) -> tuple[str, dict[str, str]]:
        return "https://api.ipgeolocation.io/ipgeo", {"apiKey": self.api_key or "", "ip": ip}

    def parse(self, payload: dict[str, Any]) -> GeoReading:
        return GeoReading(
            source=self.name,
            country_code=self.pick(payload, "country_code2"),
            region=self.pick(payload, "state_prov"),
            city=self.pick(payload, "city"),
            lat=self.pick(payload, "latitude"),
            lon=self.pick(payload, "longitude"),
            asn=self.pick(payload, "asn"),
            org=self.pick(payload, "organization", "isp"),
        )


class InternetDataProvider(GeoProvider):
    """InternetData answers country, ASN and owner without a key."""

    name = "internetdata"

    def request(self, ip: str) -> tuple[str, dict[str, str]]:
        return f"https://api.internetdata.io/{ip}", {}

    def parse(self, payload: dict[str, Any]) -> GeoReading:
        lat, lon = self.pick(payload, "latitude", "lat"), self.pick(payload, "longitude", "lon", "lng")
        if lat is None and isinstance(payload.get("loc"), str):
            lat, _, lon = payload["loc"].partition(",")
        return GeoReading(
            source=self.name,
            country_code=self.pick(payload, "country_code", "countryCode", "country"),
            region=self.pick(payload, "region", "region_name"),
            city=self.pick(payload, "city"),
            lat=lat,
            lon=lon,
            asn=self.pick(payload, "asn", "as_number"),
            org=self.pick(payload, "org", "owner", "organization", "as_name"),
        )


class Ip2LocationProvider(GeoProvider):
    """IP2Location.io. Works without a key (1,000 lookups a day); a key raises the limit."""

    name = "ip2location"

    def request(self, ip: str) -> tuple[str, dict[str, str]]:
        params = {"ip": ip}
        if self.api_key:
            params["key"] = self.api_key
        return "https://api.ip2location.io/", params

    def parse(self, payload: dict[str, Any]) -> GeoReading:
        return GeoReading(
            source=self.name,
            country_code=self.pick(payload, "country_code"),
            region=self.pick(payload, "region_name"),
            city=self.pick(payload, "city_name"),
            lat=self.pick(payload, "latitude"),
            lon=self.pick(payload, "longitude"),
            asn=self.pick(payload, "asn"),
            org=self.pick(payload, "as"),
        )
