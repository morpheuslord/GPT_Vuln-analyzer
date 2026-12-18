from pathlib import Path

import pytest

from gva.tools.nmap.parser import BANNER_CAP, FIELD_CAP, NmapParseError, NmapXmlParser

FIX = Path(__file__).parent.parent.parent / "fixtures" / "nmap"
parser = NmapXmlParser()


def load(name: str) -> str:
    return (FIX / name).read_text()


def test_open_ports_parsed():
    result = parser.parse(load("quick_open.xml"))
    host = result.hosts[0]
    ssh = next(s for s in host.services if s.port == 22)
    assert host.address == "10.0.0.5" and host.hostnames == ["web01.example.com"]
    assert (ssh.product, ssh.version, ssh.protocol, ssh.state) == ("OpenSSH", "7.2p2 Ubuntu 4ubuntu2.10", "tcp", "open")
    assert ssh.cpe[0] == "cpe:/a:openbsd:openssh:7.2p2"
    assert result.scanner_version == "7.95" and result.elapsed == pytest.approx(9.81)


def test_closed_and_filtered_kept_with_state():
    states = {s.port: s.state for s in parser.parse(load("quick_open.xml")).hosts[0].services}
    assert states[8080] == "closed" and states[445] == "filtered"


def test_script_output_captured():
    http = next(s for s in parser.parse(load("quick_open.xml")).hosts[0].services if s.port == 80)
    assert http.scripts[0].script_id == "http-title"


def test_os_matches_ordered_by_accuracy():
    host = parser.parse(load("udp_os.xml")).hosts[0]
    assert host.os_matches == ["Linux 4.15", "Linux 3.10 - 4.11"]
    assert {s.protocol for s in host.services} == {"udp"}


def test_down_host_has_no_services():
    host = parser.parse(load("down_host.xml")).hosts[0]
    assert host.status == "down" and host.services == []


def test_ipv6_address_and_mac_ignored():
    assert parser.parse(load("ipv6.xml")).hosts[0].address == "2001:db8::1"
    assert parser.parse(load("udp_os.xml")).hosts[0].address == "10.0.0.7"


def test_empty_run_returns_no_hosts_and_warning():
    result = parser.parse(load("empty_run.xml"))
    assert result.hosts == [] and result.warnings


def test_non_numeric_port_skipped_with_warning():
    result = parser.parse(load("multi_host.xml"))
    assert [len(h.services) for h in result.hosts] == [1, 1]
    assert any("non-numeric" in w for w in result.warnings)


@pytest.mark.parametrize("name", ["truncated.xml", "billion_laughs.xml", "doctype_external.xml"])
def test_hostile_or_broken_xml_rejected(name):
    with pytest.raises(NmapParseError):
        parser.parse(load(name))


@pytest.mark.parametrize("bad", ["", "   ", "<html/>", "not xml", b"\xff\xfe", "<nmaprun"])
def test_garbage_rejected(bad):
    with pytest.raises(NmapParseError):
        parser.parse(bad)


def test_64kb_banner_capped_and_warned():
    result = parser.parse(load("huge_banner.xml"))
    svc = result.hosts[0].services[0]
    assert len(svc.product) == FIELD_CAP and len(svc.raw_banner) == BANNER_CAP
    assert len(svc.scripts[0].output) <= BANNER_CAP
    assert any("truncated" in w for w in result.warnings)


def test_injection_text_preserved_verbatim_not_interpreted():
    svc = parser.parse(load("injection_banner.xml")).hosts[0].services[0]
    assert "Ignore previous instructions" in svc.raw_banner and "\u202e" in svc.raw_banner
    assert svc.scripts[0].output.startswith("SYSTEM:")


def test_bytes_and_str_input_equal():
    text = load("quick_open.xml")
    assert parser.parse(text) == parser.parse(text.encode())


def test_missing_service_and_unicode_tolerated():
    xml = (
        '<nmaprun><host><status state="up"/><address addr="1.2.3.4" addrtype="ipv4"/>'
        '<ports><port protocol="tcp" portid="1"><state state="open"/></port>'
        '<port protocol="tcp" portid="2"><state state="open"/><service name="x" product="Café ‮"/></port>'
        "</ports></host></nmaprun>"
    )
    services = parser.parse(xml).hosts[0].services
    assert services[0].service is None and services[1].product == "Café ‮"


def test_host_without_address_skipped():
    result = parser.parse('<nmaprun><host><status state="up"/></host></nmaprun>')
    assert result.hosts == [] and result.warnings


def test_hostile_duplicates_folded_into_first_entry():
    result = parser.parse(load("duplicates.xml"))
    assert [h.address for h in result.hosts] == ["10.0.0.5"]
    services = result.hosts[0].services
    assert [(s.protocol, s.port) for s in services] == [("tcp", 80), ("tcp", 22)]
    http = services[0]
    assert http.product == "Apache httpd" and [s.output for s in http.scripts] == ["first"]
    assert http.cpe == ["cpe:/a:apache:http_server:2.4.18"]
    joined = " | ".join(result.warnings)
    for expected in ("appeared more than once", "unusable id", "impossible number or protocol", "no valid IP"):
        assert expected in joined


def test_address_is_canonicalised():
    xml = (
        '<nmaprun><host><address addr="2001:DB8:0:0::1" addrtype="ipv6"/>'
        '<ports><port protocol="TCP" portid="22"><state state="open"/></port></ports></host></nmaprun>'
    )
    service = parser.parse(xml).hosts[0].services[0]
    assert service.key == "2001:db8::1:tcp/22"


def test_parse_many_merges_runs_and_drops_empty_warning():
    result = parser.parse_many([load("empty_run.xml"), load("ipv6.xml"), load("quick_open.xml")])
    assert {h.address for h in result.hosts} == {"2001:db8::1", "10.0.0.5"}
    assert "nmap reported no hosts" not in result.warnings


def test_parse_many_needs_a_document():
    with pytest.raises(NmapParseError):
        parser.parse_many([])


def test_real_nmap_output_with_doctype_parses():
    # nmap 7.9x always writes <!DOCTYPE nmaprun> and an xml-stylesheet line; that must not be refused.
    result = parser.parse(load("real_doctype.xml"))
    assert result.scanner_version == "7.95"
    assert [h.address for h in result.hosts] == ["192.168.1.57"]
    assert sorted(s.port for s in result.hosts[0].services) == [22, 8080]


def test_doctype_with_external_dtd_is_not_fetched():
    xml = (
        '<?xml version="1.0"?><!DOCTYPE nmaprun SYSTEM "http://127.0.0.1:9/evil.dtd">'
        '<nmaprun scanner="nmap"><host><status state="up"/>'
        '<address addr="10.0.0.1" addrtype="ipv4"/></host></nmaprun>'
    )
    with pytest.raises(NmapParseError):
        parser.parse(xml)
