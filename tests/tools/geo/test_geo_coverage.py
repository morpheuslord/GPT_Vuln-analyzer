"""Coverage: what a geo run says it looked up and matched."""

import respx

from tests.tools.geo.test_geo_tool import IP, KEY, make_ctx, mount, run, tool


def values(report) -> dict[str, str]:
    return {i.label: i.value for i in report.coverage.items}


@respx.mock
async def test_geo_coverage_counts_addresses_sources_and_matches():
    mount()
    raw, report = await run(tool(), targets=(IP, "10.0.0.1"))
    cov = report.coverage
    got = values(report)
    assert raw.data["providers"] == ["internetdata", "ip2location"]
    assert got["targets"] == f"2 (10.0.0.1, {IP})"
    assert got["addresses"] == "2: 1 looked up, 1 private or reserved (not looked up)"
    assert got["sources asked"] == "internetdata, ip2location"
    assert got["lookups"] == "2 answered, 0 failed or warned"
    assert got["matches"] == "1 of 1 located"
    assert got["verdict precision"] == "1 city"
    assert got["ASN found"] == "1"
    assert cov.sample == [f"{IP} Frankfurt, DE (city) AS64500"]
    assert cov.empty_reason is None
    assert cov.summary == "Looked up 1 address with 2 sources: 1 located."
    assert KEY not in cov.model_dump_json()


async def test_private_only_sets_empty_reason():
    _, report = await run(tool(), targets=("10.0.0.1",), ctx=make_ctx(resolved=()))
    assert report.coverage.empty_reason == (
        "Every address was private or reserved, so none was sent to a geolocation source."
    )


async def test_no_sources_sets_empty_reason():
    @respx.mock
    async def inner():
        mount()
        return await run(tool(providers=[]))

    _, report = await inner()
    assert report.coverage.empty_reason == "No geolocation source was available, so addresses were not located."
    assert values(report)["sources asked"] == "none configured"
