"""Turns nmap ``-oX`` output into typed records, safely."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from xml.etree.ElementTree import Element, ParseError

# defusedxml ships no type hints and the project does not pull in a stubs package for it.
from defusedxml import DefusedXmlException  # type: ignore[import-untyped]
from defusedxml.ElementTree import fromstring  # type: ignore[import-untyped]

from gva.errors import GVAError
from gva.tools.nmap.models import HostResult, ScanInfo, ScanResult, ScriptResult, ServiceFinding

FIELD_CAP = 2048
BANNER_CAP = 64 * 1024
PROTOCOLS = frozenset({"tcp", "udp", "sctp", "ip"})
NO_HOSTS = "nmap reported no hosts"
# NSE script ids are short names like smb-vuln-ms17-010; anything else would end up inside fact ids.
_SCRIPT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
# Port states (open, closed, filtered, open|filtered, ...) and scan types (connect, syn, udp, ...).
_WORD = re.compile(r"^[a-z][a-z|_-]{0,31}$")
MAX_PORT_COUNT = 65536


# nmap writes exactly this; anything longer could carry entities or an external DTD.
_BARE_DOCTYPE = re.compile(rb"<!DOCTYPE\s+nmaprun\s*>")


class NmapParseError(GVAError):
    """The XML is malformed, truncated, or uses features (DTDs, entities) we refuse to parse."""


class NmapXmlParser:
    """Reads nmap XML with defusedxml, so entity bombs and external entities never run.

    Real nmap output starts with ``<!DOCTYPE nmaprun>`` and an ``xml-stylesheet`` instruction, so
    that one bare declaration is removed before parsing. Any other DOCTYPE (an internal subset,
    entity declarations, a SYSTEM or PUBLIC reference) is still refused, which is what stops XXE
    and billion-laughs files.

    The XML may come from a hostile file or a tampered scan, so every record is checked before
    it becomes a fact: addresses must be IP addresses, ports 0-65535, protocols ones nmap uses,
    and a repeated host, port or script is folded into the first one with a warning. That keeps
    fact ids unique whatever the file contains.
    """

    def parse(self, xml: str | bytes) -> ScanResult:
        """Parse a full nmap run. Raises ``NmapParseError`` for anything that is not safe, valid nmap XML."""
        if isinstance(xml, str):
            xml = xml.encode("utf-8", errors="replace")
        if not xml.strip():
            raise NmapParseError("nmap produced no XML output")
        try:
            root = fromstring(_BARE_DOCTYPE.sub(b"", xml, count=1), forbid_dtd=True)
        except DefusedXmlException as exc:
            raise NmapParseError(f"refused unsafe XML: {exc}") from exc
        except ParseError as exc:
            raise NmapParseError(f"nmap XML is malformed or truncated: {exc}") from exc
        if root.tag != "nmaprun":
            raise NmapParseError(f"not nmap output (root element is {root.tag!r})")

        result = ScanResult(scanner_version=root.get("version"), args=root.get("args"))
        finished = root.find("runstats/finished")
        if finished is not None:
            result.elapsed = self._number(finished.get("elapsed"))
        result.scan_info = self._scan_info(root)
        counts = root.find("runstats/hosts")
        if counts is not None:
            result.hosts_up, result.hosts_down, result.hosts_total = (
                self._count(counts.get(name), 1 << 32) for name in ("up", "down", "total")
            )
        for host_el in root.findall("host"):
            host = self._host(host_el, result.warnings)
            if host is not None:
                self._add_host(result, host)
        if not result.hosts:
            result.warnings.append(NO_HOSTS)
        return result

    def parse_many(self, documents: Iterable[str | bytes]) -> ScanResult:
        """Parse several runs (for example one IPv4 and one IPv6 run) into one result."""
        merged: ScanResult | None = None
        for document in documents:
            result = self.parse(document)
            if merged is None:
                merged = result
                continue
            merged.warnings += result.warnings
            merged.args = " ; ".join(a for a in (merged.args, result.args) if a) or None
            if result.elapsed is not None:
                merged.elapsed = (merged.elapsed or 0.0) + result.elapsed
            merged.scan_info += result.scan_info
            for name in ("hosts_up", "hosts_down", "hosts_total"):
                mine, theirs = getattr(merged, name), getattr(result, name)
                if theirs is not None:
                    setattr(merged, name, (mine or 0) + theirs)
            for host in result.hosts:
                self._add_host(merged, host)
        if merged is None:
            raise NmapParseError("nmap produced no XML output")
        if merged.hosts:
            merged.warnings = [w for w in merged.warnings if w != NO_HOSTS]
        return merged

    # ---- folding repeated records ----------------------------------------------------------

    def _add_host(self, result: ScanResult, host: HostResult) -> None:
        """Append a host, or fold it into an earlier host with the same address."""
        earlier = next((h for h in result.hosts if h.address == host.address), None)
        if earlier is None:
            result.hosts.append(host)
            return
        result.warnings.append(f"host {host.address} appeared more than once; its records were merged")
        earlier.hostnames += [n for n in host.hostnames if n not in earlier.hostnames]
        earlier.os_matches = earlier.os_matches or host.os_matches
        for state, count in host.extra_ports.items():
            earlier.extra_ports.setdefault(state, count)
        if earlier.status != "up" and host.status == "up":
            earlier.status = "up"
        for service in host.services:
            self._add_service(earlier, service, result.warnings)

    @staticmethod
    def _add_service(host: HostResult, service: ServiceFinding, warnings: list[str]) -> None:
        """Append a port unless the host already has it; the first entry wins."""
        if any(s.protocol == service.protocol and s.port == service.port for s in host.services):
            warnings.append(f"port {service.key} appeared more than once; only the first entry was kept")
            return
        host.services.append(service)

    # ---- elements --------------------------------------------------------------------------

    @staticmethod
    def _number(value: str | None) -> float | None:
        try:
            return float(value) if value is not None else None
        except ValueError:
            return None

    @staticmethod
    def _count(value: str | None, limit: int) -> int | None:
        """A whole number from 0 to ``limit``, or None when the attribute is missing or nonsense."""
        try:
            number = int(value) if value is not None else None
        except ValueError:
            return None
        return number if number is not None and 0 <= number <= limit else None

    def _scan_info(self, root: Element) -> list[ScanInfo]:
        """What each ``<scaninfo>`` says was scanned. Unknown types or protocols are left out."""
        found: list[ScanInfo] = []
        for el in root.findall("scaninfo"):
            scan_type, protocol = (el.get("type") or "").lower(), (el.get("protocol") or "").lower()
            if _WORD.match(scan_type) and protocol in PROTOCOLS:
                found.append(
                    ScanInfo(
                        scan_type=scan_type,
                        protocol=protocol,
                        services=self._count(el.get("numservices"), MAX_PORT_COUNT),
                    )
                )
        return found

    def _extra_ports(self, el: Element) -> dict[str, int]:
        """Counts of the ports nmap folded into ``<extraports>``, per state."""
        states: dict[str, int] = {}
        for extra in el.findall("ports/extraports"):
            state = (extra.get("state") or "").lower()
            count = self._count(extra.get("count"), MAX_PORT_COUNT)
            if _WORD.match(state) and count is not None:
                states[state] = min(states.get(state, 0) + count, MAX_PORT_COUNT)
        return states

    @staticmethod
    def _cap(value: str | None, limit: int, what: str, warnings: list[str]) -> str | None:
        if value is not None and len(value) > limit:
            warnings.append(f"{what} truncated from {len(value)} to {limit} characters")
            return value[:limit]
        return value

    @staticmethod
    def _address(el: Element, warnings: list[str]) -> str | None:
        """The host's IP address in canonical form, or None when it has no valid one."""
        raw = next((a.get("addr") for a in el.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        try:
            return str(ipaddress.ip_address((raw or "").strip()))
        except ValueError:
            warnings.append("skipped a host with no valid IP address")
            return None

    def _host(self, el: Element, warnings: list[str]) -> HostResult | None:
        address = self._address(el, warnings)
        if address is None:
            return None
        status = el.find("status")
        names = (h.get("name", "")[:255] for h in el.findall("hostnames/hostname") if h.get("name"))
        host = HostResult(
            address=address,
            status=(status.get("state") if status is not None else None) or "unknown",
            hostnames=list(dict.fromkeys(names)),
        )
        matches = sorted(el.findall("os/osmatch"), key=lambda m: -(self._number(m.get("accuracy")) or 0.0))
        host.os_matches = [m.get("name", "") for m in matches if m.get("name")]
        host.extra_ports = self._extra_ports(el)
        for port_el in el.findall("ports/port"):
            service = self._service(address, port_el, warnings)
            if service is not None:
                self._add_service(host, service, warnings)
        return host

    def _scripts(self, el: Element, label: str, warnings: list[str]) -> list[ScriptResult]:
        """Script results for one port, one per script id (the first wins)."""
        scripts: dict[str, ScriptResult] = {}
        for s in el.findall("script"):
            sid = s.get("id", "")
            if not _SCRIPT_ID.match(sid):
                warnings.append(f"skipped a script with an unusable id on {label}")
                continue
            if sid in scripts:
                warnings.append(f"script {sid} appeared more than once on {label}; only the first was kept")
                continue
            output = self._cap(s.get("output", ""), BANNER_CAP, f"script {sid} on {label}", warnings) or ""
            scripts[sid] = ScriptResult(script_id=sid, output=output)
        return list(scripts.values())

    def _service(self, address: str, el: Element, warnings: list[str]) -> ServiceFinding | None:
        try:
            port = int(el.get("portid", ""))
        except ValueError:
            warnings.append(f"skipped a port with a non-numeric id on {address}")
            return None
        protocol = (el.get("protocol") or "tcp").lower()
        if not 0 <= port <= 65535 or protocol not in PROTOCOLS:
            warnings.append(f"skipped a port with an impossible number or protocol on {address}")
            return None
        state_el = el.find("state")
        svc = el.find("service")
        attr = svc.get if svc is not None else (lambda _name: None)
        label = f"{address}:{port}"
        fields = {
            name: self._cap(attr(name), FIELD_CAP, f"{name} on {label}", warnings)
            for name in ("name", "product", "version", "extrainfo")
        }
        cpe_elements = svc.findall("cpe") if svc is not None else []
        cpes = [c.text.strip()[:FIELD_CAP] for c in cpe_elements if c.text and c.text.strip()]
        banner = " ".join(p for p in (attr("product"), attr("version"), attr("extrainfo")) if p)
        return ServiceFinding(
            host=address,
            port=port,
            protocol=protocol,
            state=(state_el.get("state") if state_el is not None else None) or "unknown",
            service=fields["name"],
            product=fields["product"],
            version=fields["version"],
            extrainfo=fields["extrainfo"],
            cpe=list(dict.fromkeys(cpes)),
            scripts=self._scripts(el, label, warnings),
            raw_banner=self._cap(banner, BANNER_CAP, f"banner on {label}", warnings) or "",
        )
