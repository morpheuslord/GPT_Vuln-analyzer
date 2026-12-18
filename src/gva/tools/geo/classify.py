"""Flags addresses whose geolocation cannot be trusted: reserved, anycast, cloud and router ranges."""

from __future__ import annotations

import ipaddress
import re
import tomllib
from pathlib import Path

from gva.scope import ScopeRules
from gva.tools.geo.models import AsnInfo

CGNAT = ipaddress.ip_network("100.64.0.0/10")
# "This network" (RFC 1122). Python 3.13 lists it as private, but it is never a real host.
THIS_NETWORK = ipaddress.ip_network("0.0.0.0/8")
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
        """Flags for addresses that are not on the public internet. These are never sent to outside services.

        An IPv6 address that carries an IPv4 one (``::ffff:10.0.0.1``, NAT64, 6to4) is judged by the
        IPv4 address inside it. Carrier-grade NAT space (100.64.0.0/10) counts as private, and any
        other address Python does not consider globally routable counts as reserved.
        """
        inner = ScopeRules.unwrap_ipv6(ip) if isinstance(ip, ipaddress.IPv6Address) else ip
        for address in dict.fromkeys((inner, ip)):
            if address.is_loopback:
                return ["loopback"]
            # Reserved goes first: since Python 3.13 is_private also covers 0.0.0.0/8 and 240.0.0.0/4.
            if (
                address.is_link_local
                or address.is_multicast
                or address.is_unspecified
                or address.is_reserved
                or address in THIS_NETWORK
            ):
                return ["reserved"]
            if address.is_private or address in CGNAT:
                return ["private"]
        if not (inner.is_global and ip.is_global):
            return ["reserved"]
        return []

    def classify(self, ip: str, asn_info: AsnInfo | None = None, rdns: str | None = None) -> list[str]:
        """Flags among private, loopback, reserved, anycast, cloud and router_like. Garbage raises ValueError."""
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
        if rdns and self.router_tokens & set(_LABEL_SPLIT.split(rdns.casefold())):
            flags.append("router_like")
        return flags
