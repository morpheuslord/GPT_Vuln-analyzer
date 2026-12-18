"""Coverage: what a dns run says it asked and what came back."""

import httpx
import respx

from gva.tools.dns.client import DnspythonClient
from tests.tools.dns.fakes import FakeDnsClient
from tests.tools.dns.helpers import build, report
from tests.tools.dns.test_tool import D, run_tool, zone


class ResolverClient(FakeDnsClient):
    def resolvers(self) -> list[str]:
        return ["192.0.2.1", "192.0.2.2"]


def values(rep) -> dict[str, str]:
    return {i.label: i.value for i in rep.coverage.items}


@respx.mock
async def test_dns_coverage_counts_queries_answers_and_checks():
    respx.get(f"https://mta-sts.{D}/.well-known/mta-sts.txt").mock(
        return_value=httpx.Response(200, text="version: STSv1\nmode: enforce\n")
    )
    client = ResolverClient(zone(), failures={(D, "CAA"): "timeout"})
    _, raw, rep = await run_tool(client)
    cov = rep.coverage
    got = values(rep)
    assert raw.data["queries"] == len(client.calls) and got["queries sent"] == f"{len(client.calls):,}"
    assert got["names queried"].startswith(f"{len(raw.data['names_queried'])} (example.com,")
    assert got["record types asked"] == "A, AAAA, NS, MX, TXT, SOA, CAA, DNSKEY, DS, NSEC3PARAM"
    assert got["answers per type"].startswith("A 1, NS 2, MX 1, TXT 2, SOA 1; no answer for AAAA, CAA")
    assert got["resolvers used"] == "192.0.2.1, 192.0.2.2"
    assert got["failures"] == "1 timeouts"
    assert got["DNSSEC"].endswith("(not signed)")
    assert got["SPF"] == "checked, record found, 1 include followed"
    assert got["DMARC"] == "checked, record found"
    assert got["DKIM"].endswith("probed, 1 with a key")
    assert got["MTA-STS"] == "checked, record found, policy fetched (HTTP 200)"
    assert got["zone transfer"] == "tried on 2 addresses, 0 allowed it"
    assert cov.sample[0] == "example.com A 192.0.2.10"
    assert cov.empty_reason is None
    assert cov.summary.startswith(f"Asked {len(client.calls)} DNS questions about ")


async def test_nxdomain_domain_sets_empty_reason():
    _, _raw, rep = await run_tool(FakeDnsClient({}))
    assert rep.coverage.empty_reason == "example.com does not exist (NXDOMAIN), so there were no records to check."
    assert rep.coverage.sample == []


def test_every_query_failed_and_old_observations_still_covered():
    statuses = dict.fromkeys(("A", "AAAA", "NS", "MX", "TXT", "SOA", "CAA", "DNSKEY", "DS", "NSEC3PARAM"), "timeout")
    rep = report(build(statuses=statuses))
    assert rep.coverage.empty_reason == "Every record query for example.com failed (timeouts or server errors)."
    assert values(rep)["failures"] == "10 timeouts"
    assert values(rep)["SPF"] == "not evaluated (the TXT query failed)"


def test_sample_lines_are_short_and_masked():
    rep = report(build(records={"TXT": ["api_key=sk-live-abcdefghijklmnop " + "x" * 400]}, statuses={"TXT": "ok"}))
    (line,) = rep.coverage.sample
    assert "sk-live" not in line and "REDACTED" in line and len(line) <= 120


def test_dnspython_client_names_its_resolvers():
    assert isinstance(DnspythonClient().resolvers(), list)
