"""What an nmap run covered: hosts, ports, port states, services and scripts, in plain words."""

from __future__ import annotations

import ipaddress
from collections import Counter

from gva.core.evidence import Coverage, CoverageItem
from gva.tools.net_coverage import counts, item, listing, plural, sample_line
from gva.tools.nmap.models import ScanResult, ServiceFinding
from gva.tools.nmap.profiles import PROFILES

SAMPLE_LIMIT = 120
# States nmap prints, in the order a person expects to read them.
STATE_ORDER = ("open", "open|filtered", "filtered", "closed", "closed|filtered", "unfiltered")


class NmapCoverage:
    """Builds the coverage record for one parsed scan. Pure: it reads the scan and nothing else."""

    def build(self, scan: ScanResult, targets: list[str], profile: int | None) -> Coverage:
        targeted = self._address_count(targets)
        up = [h for h in scan.hosts if h.status == "up"]
        hosts_up = scan.hosts_up if scan.hosts_up is not None else len(up)
        listed_down = sum(1 for h in scan.hosts if h.status != "up")
        hosts_down = scan.hosts_down if scan.hosts_down is not None else listed_down
        # A recorded scan may cover more hosts than the target names; count what nmap reports too.
        targeted = max(targeted, scan.hosts_total or 0, len(scan.hosts))
        states = self._states(scan)
        services = [s for h in up for s in h.services if s.state == "open" and (s.service or s.product)]
        scripts = sorted({script.script_id for h in scan.hosts for s in h.services for script in s.scripts})
        ports = self._ports_scanned(scan)

        items: list[CoverageItem] = [
            item("hosts targeted", self._targets(targeted, targets)),
            item("hosts up", f"{hosts_up:,}"),
            item("hosts down", f"{hosts_down:,}"),
        ]
        if profile in PROFILES:
            item_profile = PROFILES[profile]
            items.append(item("scan profile", f"{item_profile.number} ({item_profile.name})"))
        items += [
            item("ports scanned", ports),
            item("port states", counts(((state, n) for state, n in states), empty="no port results")),
            item("services identified", self._services(services)),
            item("scripts run", listing(scripts)),
        ]
        if any(h.os_matches for h in up):
            items.append(item("OS guesses", plural(sum(1 for h in up if h.os_matches), "host")))
        if scan.scanner_version:
            items.append(item("nmap version", sample_line(scan.scanner_version, 40)))
        if scan.elapsed is not None:
            items.append(item("elapsed", f"{scan.elapsed:.1f} s"))

        empty_reason = None
        if hosts_up == 0:
            empty_reason = f"No host answered: {plural(targeted, 'address', 'addresses')} targeted, none up."
        open_count = dict(states).get("open", 0)
        summary = (
            f"nmap scanned {plural(targeted, 'address', 'addresses')}, {ports}: "
            f"{plural(hosts_up, 'host')} up, {plural(open_count, 'open port')}, "
            f"{plural(len(services), 'service')} identified"
        )
        if scan.elapsed is not None:
            summary += f", in {scan.elapsed:.1f} s"
        return Coverage(
            summary=summary + ".",
            items=items,
            sample=[self._sample(s) for h in up for s in h.services if s.state == "open"][:5],
            empty_reason=empty_reason,
        )

    @staticmethod
    def _address_count(targets: list[str]) -> int:
        total = 0
        for target in targets:
            try:
                total += ipaddress.ip_network(target, strict=False).num_addresses
            except ValueError:
                total += 1
        return total

    @staticmethod
    def _targets(count: int, targets: list[str]) -> str:
        shown = listing((sample_line(t, 60) for t in targets), limit=3, empty="")
        return f"{count:,} ({shown})" if shown else f"{count:,}"

    @staticmethod
    def _states(scan: ScanResult) -> list[tuple[str, int]]:
        """Port results per state, listed ports and the ones nmap folded into ``extraports`` together."""
        tally: Counter[str] = Counter()
        for host in scan.hosts:
            tally.update(s.state for s in host.services)
            tally.update(host.extra_ports)
        tally.setdefault("open", 0)
        tally.setdefault("closed", 0)
        tally.setdefault("filtered", 0)
        ordered = [(state, tally.pop(state)) for state in STATE_ORDER if state in tally]
        return ordered + sorted(tally.items())

    @staticmethod
    def _ports_scanned(scan: ScanResult) -> str:
        """``top 100 TCP (connect scan)``; ``all 65535 TCP`` for ``-p-``; per protocol for mixed scans."""
        flags = (scan.args or "").split()
        top = "--top-ports" in flags
        all_ports = "-p-" in flags
        parts = []
        for info in scan.scan_info:
            proto = info.protocol.upper()
            if info.services is None:
                count = f"{proto} ports"
            elif all_ports and info.services >= 65535:
                count = f"all {info.services:,} {proto} ports"
            elif top:
                count = f"top {info.services:,} {proto} ports"
            else:
                count = f"{info.services:,} {proto} ports"
            parts.append(f"{count} ({info.scan_type} scan)")
        return ", ".join(dict.fromkeys(parts)) or "ports not stated in the XML"

    @staticmethod
    def _services(services: list[ServiceFinding]) -> str:
        if not services:
            return "none"
        names = Counter(sample_line(s.service or s.product or "", 30) for s in services)
        named = [f"{name} x{n}" if n > 1 else name for name, n in names.most_common()]
        return f"{len(services):,}: {listing(named)}"

    @staticmethod
    def _sample(svc: ServiceFinding) -> str:
        words = [w for w in (svc.service, svc.product, svc.version) if w]
        host = f"[{svc.host}]" if ":" in svc.host else svc.host
        return sample_line(f"{host}:{svc.port}/{svc.protocol} {' '.join(words)}".strip(), SAMPLE_LIMIT)
