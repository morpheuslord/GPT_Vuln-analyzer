"""Coverage: what a subdomain run says it gathered, resolved and probed."""

import respx

from gva.tools.subdomains.checks import SubdomainSuite
from gva.tools.subdomains.observation import SubdomainObservation
from tests.tools.subdomains.test_tool import mock_ct, run


def values(report) -> dict[str, str]:
    return {i.label: i.value for i in report.coverage.items}


@respx.mock
async def test_subdomain_coverage_counts_sources_resolution_and_probes(tmp_path):
    mock_ct()
    _, raw, report = await run(tmp_path)
    cov = report.coverage
    got = values(report)
    assert got["sources used"] == "certificate transparency (crt.sh) 4, wordlist 2"
    assert got["candidate names"] == "5"
    assert got["names in CT logs"] == "4"
    assert got["names resolved"] == "5 looked up: 3 resolved, 2 NXDOMAIN"
    assert got["hosts confirmed"] == "4 (2 through a CNAME)"
    assert got["takeover probes"] == (
        "4 hosts checked, 1 fetched over HTTP, 0 unreachable, 2 matched a vulnerable fingerprint"
    )
    assert got["dangling delegations"] == "1"
    assert "www.example.com 192.0.2.1" in cov.sample
    assert any(line.startswith("shop.example.com CNAME bucket.s3.amazonaws.com") for line in cov.sample)
    assert cov.empty_reason is None
    assert cov.summary == (
        "Gathered 5 candidate names for example.com, resolved them and confirmed 4 hosts; 4 hosts checked for takeover."
    )
    assert raw.data["takeover_checked"] == 4


async def test_resolution_off_and_nothing_found():
    report = SubdomainSuite().run(SubdomainObservation(domain="example.com", resolved=False, candidate_count=3))
    assert values(report)["names resolved"] == "none (resolution was turned off)"
    assert report.coverage.empty_reason is None

    report = SubdomainSuite().run(SubdomainObservation(domain="example.com"))
    assert report.coverage.empty_reason == "No candidate names were found for example.com, so nothing was resolved."

    report = SubdomainSuite().run(SubdomainObservation(domain="example.com", candidate_count=7))
    assert report.coverage.empty_reason == "None of the 7 candidate names resolved inside the scope."
