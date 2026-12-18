"""Coverage: what an nmap run says it examined."""

from datetime import UTC, datetime
from pathlib import Path

from gva.core.tool import RawObservation
from gva.tools.nmap.parser import NmapXmlParser
from gva.tools.nmap.tool import NmapTool

FIX = Path(__file__).parent.parent.parent / "fixtures" / "nmap"


def raw(name: str, targets: list[str] | None = None, profile: int = 1) -> RawObservation:
    return RawObservation(
        tool="nmap",
        subject="192.168.1.57",
        data={"xml": [(FIX / name).read_text()], "targets": targets or ["192.168.1.57"], "profile": profile},
        collected_at=datetime.now(UTC),
    )


def values(report) -> dict[str, str]:
    return {i.label: i.value for i in report.coverage.items}


def test_real_nmap_output_coverage():
    report = NmapTool(intel=None, index=None).analyse(raw("real_doctype.xml"))
    cov = report.coverage
    got = values(report)
    assert got["hosts targeted"] == "1 (192.168.1.57)"
    assert got["hosts up"] == "1" and got["hosts down"] == "0"
    assert got["scan profile"] == "1 (Quick)"
    assert got["ports scanned"] == "top 100 TCP ports (connect scan)"
    assert got["port states"] == "2 open, 98 closed"
    assert got["services identified"] == "2: ssh, http"
    assert got["scripts run"] == "none"
    assert got["nmap version"] == "7.95" and got["elapsed"] == "12.0 s"
    assert cov.sample == [
        "192.168.1.57:22/tcp ssh OpenSSH 9.6p1 Ubuntu 3ubuntu13.5",
        "192.168.1.57:8080/tcp http nginx 1.24.0",
    ]
    assert cov.empty_reason is None
    assert cov.summary.startswith("nmap scanned 1 address, top 100 TCP ports (connect scan): 1 host up, 2 open ports")


def test_no_host_answered_sets_empty_reason():
    cov = NmapTool(intel=None, index=None).analyse(raw("down_host.xml", ["10.0.0.9"])).coverage
    assert cov.empty_reason == "No host answered: 1 address targeted, none up."
    assert cov.sample == []
    assert "0 hosts up" in cov.summary


def test_scripts_listed_and_hostile_banner_sample_is_clean():
    cov = NmapTool(intel=None, index=None).analyse(raw("vuln_scripts.xml")).coverage
    scripts = {i.label: i.value for i in cov.items}["scripts run"]
    assert "smb-vuln-ms17-010" in scripts and "ssl-heartbleed" in scripts

    cov = NmapTool(intel=None, index=None).analyse(raw("huge_banner.xml")).coverage
    assert cov.sample and all(len(line) <= 120 for line in cov.sample)
    assert all("\x1b" not in line and "\n" not in line for line in cov.sample)


def test_scaninfo_extraports_and_runstats_parsed():
    scan = NmapXmlParser().parse((FIX / "real_doctype.xml").read_text())
    assert [(i.scan_type, i.protocol, i.services) for i in scan.scan_info] == [("connect", "tcp", 100)]
    assert scan.hosts[0].extra_ports == {"closed": 98}
    assert (scan.hosts_up, scan.hosts_down, scan.hosts_total) == (1, 0, 1)


def test_cidr_target_counts_every_address():
    cov = NmapTool(intel=None, index=None).analyse(raw("down_host.xml", ["10.0.0.0/30"])).coverage
    assert {i.label: i.value for i in cov.items}["hosts targeted"].startswith("4 ")
    assert cov.empty_reason == "No host answered: 4 addresses targeted, none up."
