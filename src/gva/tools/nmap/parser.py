"""Turns nmap ``-oX`` output into typed records, safely."""

from __future__ import annotations

from xml.etree.ElementTree import Element, ParseError

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import fromstring

from gva.errors import GVAError
from gva.tools.nmap.models import HostResult, ScanResult, ScriptResult, ServiceFinding

FIELD_CAP = 2048
BANNER_CAP = 64 * 1024


class NmapParseError(GVAError):
    """The XML is malformed, truncated, or uses features (DTDs, entities) we refuse to parse."""


class NmapXmlParser:
    """Reads nmap XML with defusedxml, so entity bombs and external entities never run."""

    def parse(self, xml: str | bytes) -> ScanResult:
        """Parse a full nmap run. Raises ``NmapParseError`` for anything that is not safe, valid nmap XML."""
        if isinstance(xml, str):
            xml = xml.encode("utf-8", errors="replace")
        if not xml.strip():
            raise NmapParseError("nmap produced no XML output")
        try:
            root = fromstring(xml, forbid_dtd=True)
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
        for host_el in root.findall("host"):
            host = self._host(host_el, result.warnings)
            if host is not None:
                result.hosts.append(host)
        if not result.hosts:
            result.warnings.append("nmap reported no hosts")
        return result

    @staticmethod
    def _number(value: str | None) -> float | None:
        try:
            return float(value) if value is not None else None
        except ValueError:
            return None

    @staticmethod
    def _cap(value: str | None, limit: int, what: str, warnings: list[str]) -> str | None:
        if value is not None and len(value) > limit:
            warnings.append(f"{what} truncated from {len(value)} to {limit} characters")
            return value[:limit]
        return value

    def _host(self, el: Element, warnings: list[str]) -> HostResult | None:
        address = next(
            (a.get("addr") for a in el.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")),
            None,
        )
        if not address:
            warnings.append("skipped a host with no IP address")
            return None
        status = el.find("status")
        host = HostResult(
            address=address,
            status=(status.get("state") if status is not None else None) or "unknown",
            hostnames=[h.get("name", "") for h in el.findall("hostnames/hostname") if h.get("name")],
        )
        matches = sorted(el.findall("os/osmatch"), key=lambda m: -(self._number(m.get("accuracy")) or 0.0))
        host.os_matches = [m.get("name", "") for m in matches if m.get("name")]
        for port_el in el.findall("ports/port"):
            service = self._service(address, port_el, warnings)
            if service is not None:
                host.services.append(service)
        return host

    def _service(self, address: str, el: Element, warnings: list[str]) -> ServiceFinding | None:
        try:
            port = int(el.get("portid", ""))
        except ValueError:
            warnings.append(f"skipped a port with a non-numeric id on {address}")
            return None
        state_el = el.find("state")
        svc = el.find("service")
        attr = svc.get if svc is not None else (lambda _name: None)
        label = f"{address}:{port}"
        fields = {
            name: self._cap(attr(name), FIELD_CAP, f"{name} on {label}", warnings)
            for name in ("name", "product", "version", "extrainfo")
        }
        scripts = [
            ScriptResult(
                script_id=s.get("id", "unknown"),
                output=self._cap(s.get("output", ""), BANNER_CAP, f"script {s.get('id')} on {label}", warnings) or "",
            )
            for s in el.findall("script")
        ]
        banner = " ".join(p for p in (attr("product"), attr("version"), attr("extrainfo")) if p)
        return ServiceFinding(
            host=address,
            port=port,
            protocol=el.get("protocol", "tcp"),
            state=(state_el.get("state") if state_el is not None else None) or "unknown",
            service=fields["name"],
            product=fields["product"],
            version=fields["version"],
            extrainfo=fields["extrainfo"],
            cpe=[c.text.strip() for c in (svc.findall("cpe") if svc is not None else []) if c.text and c.text.strip()],
            scripts=scripts,
            raw_banner=self._cap(banner, BANNER_CAP, f"banner on {label}", warnings) or "",
        )
