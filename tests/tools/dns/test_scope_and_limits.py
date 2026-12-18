"""Scope, rate limits and hostile numbers in the dns tool.

The domain is scope-checked once; underscore service names derived from it are queried
without a guard check (the guard refuses underscore labels as hosts). Anything contacted
directly (name servers, the MTA-STS web host) must pass the guard itself.
"""

import httpx
import pytest
import respx

from gva.tools.dns.client import AxfrResult, RequestPacer
from gva.tools.dns.collector import DnsCollector
from gva.tools.dns.models import DnsInput
from gva.tools.dns.observation import MtaStsPolicy
from gva.tools.dns.tool import DnsTool
from tests.tools.dns.fakes import FakeContext, FakeDnsClient, make_guard
from tests.tools.dns.helpers import build, report, rule_ids

D = "example.com"
POLICY_URL = f"https://mta-sts.{D}/.well-known/mta-sts.txt"


def zone():
    return {
        D: {"A": ["192.0.2.10"], "NS": ["ns1.example.com.", "ns2.example.net."], "MX": ["10 mail.example.com."]},
        "ns1.example.com": {"A": ["192.0.2.53"]},
        "ns2.example.net": {"A": ["198.51.100.53"]},
        f"_dmarc.{D}": {"TXT": ["v=DMARC1; p=reject; rua=mailto:r@example.com"]},
        f"_mta-sts.{D}": {"TXT": ["v=STSv1; id=1"]},
        f"mta-sts.{D}": {"A": ["192.0.2.80"]},
    }


async def run(client, guard, addresses=None, **inputs):
    tool = DnsTool(client=client)
    raw = await tool.collect(DnsInput(domain=D, **inputs), FakeContext(guard, addresses or {}))
    return raw, tool.analyse(raw)


# Bare @respx.mock starts the global router, the one respx.get() adds routes to. With arguments it would
# start a separate router and every request would come back as not mocked.
@respx.mock
async def test_apex_only_scope_queries_underscore_names_but_skips_the_policy_host():
    route = respx.get(POLICY_URL).mock(return_value=httpx.Response(200, text="version: STSv1"))
    client = FakeDnsClient(zone())
    _, report_ = await run(client, make_guard(D), {f"mta-sts.{D}": ["192.0.2.80"]})
    asked = {name for name, _ in client.calls}
    assert {f"_dmarc.{D}", f"_mta-sts.{D}", f"default._domainkey.{D}"} <= asked
    assert not route.called  # mta-sts.example.com is not in an apex-only scope
    assert "GVA-DNS-MTASTS-001" not in {f.rule_id for f in report_.findings}
    assert any("MTA-STS policy not fetched" in w for w in report_.warnings)


def test_derived_names_only_from_fixed_prefixes():
    collector = DnsCollector(FakeDnsClient({}), FakeContext(make_guard(D)))
    collector._domain = D
    assert collector._derived("_dmarc") == f"_dmarc.{D}"
    assert collector._derived("s1.mail._domainkey") == f"s1.mail._domainkey.{D}"
    for bad in ["", "evil.org", "_dmarc.evil.org.", "../x", "_DMARC", "x._domainkey\n", "_report._dmarc"]:
        with pytest.raises(ValueError):
            collector._derived(bad)


async def test_port_53_not_allowed_means_no_direct_ns_contact_and_no_lame_claim():
    client = FakeDnsClient(zone(), axfr={"192.0.2.53": AxfrResult(status="allowed", record_count=3)})
    calls: list[str] = []

    async def authoritative(ip, zone_name):
        calls.append(ip)
        return True

    client.is_authoritative = authoritative  # type: ignore[method-assign]
    _, report_ = await run(client, make_guard(D, "*.example.com", ports=(443,)), check_mta_sts=False)
    assert client.axfr_calls == [] and calls == []
    assert "direct_ns_contact" in report_.checks_skipped and "zone_transfer" in report_.checks_skipped
    ids = {f.rule_id for f in report_.findings}
    assert "GVA-DNS-DELEG-001" not in ids and "GVA-DNS-AXFR-001" not in ids


async def test_out_of_scope_name_server_is_not_called_lame():
    _, report_ = await run(
        FakeDnsClient(zone()), make_guard(D, "*.example.com", cidrs=("192.0.2.0/24",)), check_mta_sts=False
    )
    assert "GVA-DNS-DELEG-001" not in {f.rule_id for f in report_.findings}
    deleg = next(f for f in report_.facts if f.fact_id == "dns:delegation")
    assert deleg.value["not_contacted"] == ["ns2.example.net"]


@respx.mock
async def test_policy_host_without_address_is_an_error_not_a_crash():
    route = respx.get(POLICY_URL).mock(return_value=httpx.Response(200))
    _, report_ = await run(FakeDnsClient(zone()), make_guard(D, "*.example.com"), {}, zone_transfer=False)
    assert not route.called
    assert "GVA-DNS-MTASTS-001" in {f.rule_id for f in report_.findings}


async def test_failed_report_authorisation_lookup_claims_nothing():
    z = zone()
    z[f"_dmarc.{D}"]["TXT"] = ["v=DMARC1; p=reject; rua=mailto:x@other.org"]
    client = FakeDnsClient(z, failures={(f"{D}._report._dmarc.other.org", "TXT"): "timeout"})
    _, report_ = await run(client, make_guard(D, "*.example.com"), check_mta_sts=False, zone_transfer=False)
    assert "GVA-DNS-DMARC-006" not in {f.rule_id for f in report_.findings}


@pytest.mark.parametrize("pct", ["²", "١٠", "9" * 5000, "-5", "50.5", " "])
def test_hostile_pct_values_never_crash(pct):
    report(build(dmarc_records=[f"v=DMARC1; p=reject; pct={pct}; rua=mailto:a@example.com"]))


@pytest.mark.parametrize("age", ["²", "9" * 5000, "١٠٠", "abc"])
def test_hostile_max_age_is_malformed_not_a_crash(age):
    text = f"version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: {age}\n"
    obs = build(
        records={"MX": ["10 mail.example.com."]},
        mta_sts_checked=True,
        mta_sts_txt=["v=STSv1; id=1"],
        mta_sts_policy=MtaStsPolicy(status=200, content_type="text/plain", text=text),
    )
    ids = rule_ids(obs)
    assert "GVA-DNS-MTASTS-006" in ids and "GVA-DNS-MTASTS-003" not in ids


def test_hostile_dnssec_numbers_never_crash():
    report(
        build(
            records={
                "DNSKEY": ["257 3 ² AAAA"],
                "DS": ["١ 13 2 AB", "9" * 5000 + " 13 2 AB"],
                "NSEC3PARAM": ["1 0 ² -"],
            }
        )
    )


async def test_pacer_spaces_requests_by_the_scope_rate():
    now = [100.0]
    slept: list[float] = []

    async def sleep(seconds):
        slept.append(round(seconds, 3))
        now[0] += seconds

    pacer = RequestPacer(2.0, clock=lambda: now[0], sleep=sleep)
    for _ in range(3):
        await pacer.wait()
    assert slept == [0.5, 0.5]
    assert RequestPacer.from_limits(make_guard(D, rps=4).limits).interval == 0.25


@pytest.mark.parametrize("bad", ["exa\u200bmple.com", "ex\u202eample.com", "exam\\ple.com", "exa\x00mple.com"])
def test_invisible_and_bidi_characters_are_refused(bad):
    with pytest.raises(ValueError):
        DnsInput(domain=bad)


@pytest.mark.parametrize("selector", ["s1\n", "s1 ", "_s1", "s1/x"])
def test_selectors_with_trailing_newline_or_specials_are_refused(selector):
    with pytest.raises(ValueError):
        DnsInput(domain=D, dkim_selectors=[selector])
