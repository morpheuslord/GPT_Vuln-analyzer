"""Flags addresses whose geolocation cannot be trusted: reserved, anycast, cloud and router ranges."""

from __future__ import annotations

import ipaddress
import re
import tomllib
from pathlib import Path

from gva.tools.geo.models import AsnInfo

DEFAULT_RANGES = Path(__file__).with_name("ranges.toml")
_LABEL_SPLIT = re.compile(r"[.\-_]+")


class RangeClassifier:
    """Turns an address, its ASN context and its reverse DNS name into a list of reliability flags."""

    def __init__(self, ranges_path: Path | None = None) -> None:
        data = tomllib.loads((ranges_path or DEFAULT_RANGES).read_text(encoding="utf-8"))
        self.anycast_nets = [ipaddress.ip_network(p) for p in data["anycast"]["prefixes"]]
        self.anycast_asns = set(data["anycast"]["asns"])
        self.anycast_words = tuple(data["anycast"]["keywords"])
        self.cloud_asns = set(data["cloud"]["asns"])
        self.cloud_words = tuple(data["cloud"]["keywords"])
        self.router_tokens = set(data["router"]["tokens"])

    @staticmethod
    def special_use(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> list[str]:
        """Flags for addresses that are not on the public internet. These are never sent to outside services."""
        if ip.is_loopback:
            return ["loopback"]
        if ip.is_private and not ip.is_link_local:
            return ["private"]
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            return ["reserved"]
        return []

    def classify(self, ip: str, asn_info: AsnInfo | None = None, rdns: str | None = None) -> list[str]:
        """Flags among private, loopback, reserved, anycast, cloud, hosting and router_like. Garbage raises ValueError."""
        address = ipaddress.ip_address(ip)
        flags = self.special_use(address)
        if flags:
            return flags
        text = " ".join(filter(None, (asn_info.holder, asn_info.rdap_name) if asn_info else ())).casefold()
        asn = asn_info.asn if asn_info else None
        if (
            any(address in net for net in self.anycast_nets if net.version == address.version)
            or asn in self.anycast_asns
            or any(w in text for w in self.anycast_words)
        ):
            flags.append("anycast")
        if asn in self.cloud_asns or any(w in text for w in self.cloud_words):
            flags.append("cloud")
        if rdns and self.router_tokens & set(_LABEL_SPLIT.split(rdns.split(".")[0].casefold() + "." + rdns.casefold())):
            flags.append("router_like")
        return flags
