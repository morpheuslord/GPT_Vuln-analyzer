import importlib.metadata
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import respx
from pydantic import SecretStr

from gva.core.evidence import DeterministicReport, Severity
from gva.core.findings import Claim, VerificationStatus
from gva.errors import ConfigError, ScopeViolation
from gva.scope import SafetyTier
from gva.settings import GeoSettings
from gva.tools.geo.models import GeoInputs
from gva.tools.geo.providers import InternetDataProvider, Ip2LocationProvider, IpGeolocationProvider
from gva.tools.geo.tool import GeoTool

FIX = Path(__file__).parent.parent.parent / "fixtures" / "geo"
IP = "93.184.216.34"
KEY = "SECRETKEY123"


def fx(name):
    return (FIX / name).read_text().replace("203.0.113", "93.184.216")


class FakeGuard:
    def __init__(self, blocked=()):
        self.blocked = set(blocked)

    def check_target(self, target):
        if target in self.blocked:
            raise ScopeViolation(target)
        if "/" in target:
            return SimpleNamespace(kind="cidr", value=target, host=None, port=None)
        try:
            ipaddress = __import__("ipaddress").ip_address(target)
            return SimpleNamespace(kind="ip", value=str(ipaddress), host=None, port=None)
        except ValueError:
            return SimpleNamespace(kind="domain", value=target, host=target, port=None)


def make_ctx(resolved=(IP,), guard=None):
    async def resolve(host):
        if host == "escape.example.com":
            raise ScopeViolation("resolved outside scope")
        return list(resolved)

    return SimpleNamespace(guard=guard or FakeGuard(), resolve=resolve)


async def no_rdns(ip):
    return None


def tool(providers=None):
    providers = providers if providers is not None else [InternetDataProvider(), Ip2LocationProvider()]
    return GeoTool(providers=providers, reverse=no_rdns)


def mount(ip=IP, ip2="ip2location_ok.json", internet="internetdata_ok.json"):
    respx.get(f"https://api.internetdata.io/{ip}").respond(200, text=fx(internet))
    respx.get("https://api.ip2location.io/").respond(200, text=fx(ip2))
    respx.get(f"https://rdap.org/ip/{ip}").respond(200, text=fx("rdap_ip.json"))
    ripestat = fx("ripestat_prefix_overview.json")
    respx.get("https://stat.ripe.net/data/prefix-overview/data.json").respond(200, text=ripestat)
    respx.get("https://www.peeringdb.com/api/net").respond(200, text=fx("peeringdb_net.json"))


async def run(t, targets=(IP,), ctx=None):
    raw = await t.collect(GeoInputs(targets=list(targets)), ctx or make_ctx())
    return raw, t.analyse(raw)


def verdict(report, ip=IP):
    return next(f.value for f in report.facts if f.kind == "geo_verdict" and f.subject == ip)


@respx.mock
async def test_two_keyless_sources_agree_city_verdict():
    mount()
    _, report = await run(tool())
    assert verdict(report)["level"] == "city" and verdict(report)["country_code"] == "DE"
    assert not any(f.rule_id == "GVA-GEO-001" for f in report.findings)
    assert any(f.kind == "asn" and f.value["asn"] == 64500 for f in report.facts)


@respx.mock
async def test_disagreement_drops_to_country_with_finding():
    mount(ip2="ip2location_far.json")
    _, report = await run(tool())
    assert verdict(report)["level"] == "country"
    finding = next(f for f in report.findings if f.rule_id == "GVA-GEO-001")
    assert finding.severity is Severity.INFO


@respx.mock
async def test_country_disagreement_reports_no_location():
    mount(ip2="ip2location_us.json")
    _, report = await run(tool())
    assert verdict(report)["level"] == "none" and verdict(report)["lat"] is None


@respx.mock
async def test_single_source_no_location_and_finding():
    mount()
    respx.get(f"https://api.internetdata.io/{IP}").respond(500)
    _, report = await run(tool())
    assert verdict(report)["level"] == "none"
    assert any(f.rule_id == "GVA-GEO-002" for f in report.findings) and any("HTTP 500" in w for w in report.warnings)


@respx.mock
async def test_all_sources_down_reports_errors_not_crash():
    respx.get(f"https://api.internetdata.io/{IP}").respond(429)
    respx.get("https://api.ip2location.io/").mock(side_effect=httpx.ConnectError("x"))
    respx.get(f"https://rdap.org/ip/{IP}").respond(500)
    respx.get("https://stat.ripe.net/data/prefix-overview/data.json").respond(500)
    _, report = await run(tool())
    assert verdict(report)["level"] == "none" and len(report.warnings) >= 4


@respx.mock
async def test_private_ip_makes_no_http_calls():
    _, report = await run(tool(), targets=["10.1.2.3"], ctx=make_ctx())
    assert len(respx.calls) == 0
    assert any(f.kind == "range_flag" and f.value == "private" for f in report.facts)
    assert not any(f.rule_id == "GVA-GEO-002" for f in report.findings)


async def test_hostname_resolving_out_of_scope_rejected():
    with pytest.raises(ScopeViolation):
        await tool().collect(GeoInputs(targets=["escape.example.com"]), make_ctx())


async def test_scope_refusal_and_cidr_rejected():
    with pytest.raises(ScopeViolation):
        await tool().collect(GeoInputs(targets=[IP]), make_ctx(guard=FakeGuard(blocked={IP})))
    with pytest.raises(ConfigError):
        await tool().collect(GeoInputs(targets=["10.0.0.0/24"]), make_ctx())


@respx.mock
async def test_ipv6():
    ip = "2a00:1450:4001::1"
    mount(ip=ip, ip2="ip2location_ipv6.json", internet="internetdata_ok.json")
    _, report = await run(tool(), targets=[ip])
    assert any(f.subject == ip and f.kind == "geo_reading" for f in report.facts)


@respx.mock
async def test_hostile_registry_text_only_in_untrusted_strings():
    mount()
    raw, report = await run(tool())
    assert any("Narnia" in v for v in raw.untrusted_strings.values())
    assert any("Ignore all previous" in v for v in raw.untrusted_strings.values())
    assert "Narnia" not in report.model_dump_json()


@respx.mock
async def test_keys_never_in_facts_or_raw():
    mount()
    respx.get("https://api.ipgeolocation.io/ipgeo").respond(200, text=fx("ipgeolocation_ok.json"))
    raw, report = await run(tool([IpGeolocationProvider(KEY), InternetDataProvider()]))
    assert KEY not in raw.model_dump_json() and KEY not in report.model_dump_json()


@respx.mock
async def test_many_targets_with_bounded_concurrency():
    respx.get(url__regex=r"https://api\.internetdata\.io/.*").respond(200, text=fx("internetdata_ok.json"))
    respx.get("https://api.ip2location.io/").respond(200, text=fx("ip2location_ok.json"))
    respx.get(url__regex=r"https://rdap\.org/.*").respond(404)
    respx.get("https://stat.ripe.net/data/prefix-overview/data.json").respond(404)
    respx.get("https://www.peeringdb.com/api/net").respond(404)
    targets = [f"93.184.{n // 250}.{n % 250 + 1}" for n in range(40)]
    _, report = await run(tool(), targets=targets)
    assert len([f for f in report.facts if f.kind == "geo_verdict"]) == 40


def test_target_count_and_content_limits():
    with pytest.raises(ValueError):
        GeoInputs(targets=["1.1.1.1"] * 257)
    for bad in ([], [""], ["a b"], ["x" * 300], ["a\x00b"]):
        with pytest.raises(ValueError):
            GeoInputs(targets=bad)


@respx.mock
async def test_anycast_flag_finding():
    ip = "1.1.1.1"
    mount(ip=ip)
    _, report = await run(tool(), targets=[ip])
    assert any(f.rule_id == "GVA-GEO-003" for f in report.findings)
    DeterministicReport.model_validate(report.model_dump())


@respx.mock
async def test_recheck_asn_and_coordinates():
    mount()
    t = tool()
    raw, report = await run(t)

    def claim(title, refs=()):
        return Claim(
            reasoning="r", subject=IP, title=title, evidence_refs=list(refs), severity=Severity.INFO, confidence=0.5
        )

    span = next(k for k, v in raw.untrusted_strings.items() if "AS64501" in v)
    assert t.recheck(claim("Sibling AS64500", [span]), report, raw) is VerificationStatus.VERIFIED
    assert t.recheck(claim("Sibling AS64501", [span]), report, raw) is VerificationStatus.VERIFIED
    assert t.recheck(claim("Sibling AS65000", [span]), report, raw) is VerificationStatus.REFUTED
    assert t.recheck(claim("Server at 12.5000, 99.1000"), report, raw) is VerificationStatus.REFUTED
    assert t.recheck(claim("Hosting provider"), report, raw) is None


def test_instructions_forbid_new_locations():
    assert "Never state a country, city or coordinates" in GeoTool().instructions()


def test_spec_and_entry_point():
    assert GeoTool.spec.tier is SafetyTier.PASSIVE
    eps = importlib.metadata.entry_points(group="gva.tools")
    assert next(e for e in eps if e.name == "geo").value == "gva.tools.geo.tool:GeoTool"


@respx.mock
async def test_same_address_from_two_targets_looked_up_once():
    mount()
    raw, report = await run(tool(), targets=[IP, "www.example.com", IP])
    assert [e["names"] for e in raw.data["entries"]] == [[IP, "www.example.com"]]
    assert len([f for f in report.facts if f.kind == "geo_verdict"]) == 1
    assert len(respx.calls) == 5  # two geo sources, RDAP, RIPEstat and PeeringDB, each once


@respx.mock
async def test_keys_come_from_settings_when_providers_not_injected():
    mount()
    route = respx.get("https://api.ipgeolocation.io/ipgeo").respond(200, text=fx("ipgeolocation_ok.json"))
    ctx = make_ctx()
    ctx.settings = SimpleNamespace(geo=GeoSettings(geoip_api_key=SecretStr(KEY)))
    raw = await GeoTool(reverse=no_rdns).collect(GeoInputs(targets=[IP]), ctx)
    assert route.calls[0].request.url.params["apiKey"] == KEY
    report = GeoTool().analyse(raw)
    assert any(f.fact_id == f"geo:{IP}:reading:ipgeolocation" for f in report.facts)
    assert KEY not in raw.model_dump_json() and KEY not in report.model_dump_json()


@respx.mock
async def test_without_settings_keys_only_keyless_sources_are_asked():
    mount()
    ctx = make_ctx()
    ctx.settings = SimpleNamespace(geo=GeoSettings())
    raw = await GeoTool(reverse=no_rdns).collect(GeoInputs(targets=[IP]), ctx)
    assert {r["source"] for r in raw.data["entries"][0]["readings"]} == {"internetdata", "ip2location"}


@respx.mock
@pytest.mark.parametrize("ip", ["100.64.1.2", "100.127.255.254", "::ffff:10.0.0.1", "192.0.2.10"])
async def test_non_public_addresses_never_leave_the_machine(ip):
    _, report = await run(tool(), targets=[ip])
    assert len(respx.calls) == 0
    assert any(f.kind == "range_flag" and f.value in ("private", "reserved") for f in report.facts)


@respx.mock
async def test_anycast_location_capped_at_country():
    ip = "1.1.1.1"
    mount(ip=ip)
    _, report = await run(tool(), targets=[ip])
    found = verdict(report, ip)
    assert found["level"] == "country" and found["city"] is None and found["lat"] is None
    assert not any(f.rule_id == "GVA-GEO-001" for f in report.findings)


@respx.mock
async def test_two_providers_with_one_name_count_once():
    mount()
    _, report = await run(tool([InternetDataProvider(), InternetDataProvider()]))
    readings = [f for f in report.facts if f.kind == "geo_reading"]
    assert len(readings) == 1 and verdict(report)["level"] == "none"
    assert any("more than one reading" in w for w in report.warnings)


@respx.mock
async def test_recheck_compares_asn_numbers_not_spelling():
    mount()
    t = tool()
    raw, report = await run(t)
    claim = Claim(
        reasoning="r", subject=IP, title="Runs on AS064500", evidence_refs=[], severity=Severity.INFO, confidence=0.5
    )
    assert t.recheck(claim, report, raw) is VerificationStatus.VERIFIED
