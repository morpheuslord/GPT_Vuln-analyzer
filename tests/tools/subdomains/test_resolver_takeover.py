import httpx
import respx
from hypothesis import given, settings
from hypothesis import strategies as st

from gva.tools.subdomains.models import Candidate
from gva.tools.subdomains.resolver import HostResolver
from gva.tools.subdomains.takeover import FingerprintTable, TakeoverChecker, TakeoverProbe
from tests.tools.dns.fakes import FakeContext, FakeDnsClient, make_guard

D = "example.com"


def make(zone, addresses, cidrs=None):
    client = FakeDnsClient(zone)
    ctx = FakeContext(make_guard(D, "*.example.com", cidrs=cidrs), addresses)
    return HostResolver(ctx, client), client, ctx


async def test_plain_cname_nxdomain_and_noanswer():
    zone = {"www.example.com": {"A": ["192.0.2.1"]}, "empty.example.com": {"TXT": ["x"]}}
    resolver, _, ctx = make(zone, {"www.example.com": ["192.0.2.1"]})
    www = await resolver.resolve("www.example.com")
    assert www.status == "resolved" and www.addresses == ["192.0.2.1"] and "www.example.com" in ctx.resolved
    assert (await resolver.resolve("empty.example.com")).status == "noanswer"
    assert (await resolver.resolve("gone.example.com")).status == "nxdomain"


async def test_cname_chain_and_dangling_target():
    zone = {"a.example.com": {"CNAME": ["b.example.com."]}, "b.example.com": {"CNAME": ["c.thirdparty.test."]}}
    resolver, *_ = make(zone, {})
    res = await resolver.resolve("a.example.com")
    assert res.cname_chain == ["b.example.com", "c.thirdparty.test"]
    assert res.target_status == "nxdomain" and res.status == "nxdomain"


async def test_cname_loop_and_hop_cap():
    loop = {"a.example.com": {"CNAME": ["b.example.com"]}, "b.example.com": {"CNAME": ["a.example.com"]}}
    resolver, *_ = make(loop, {})
    res = await resolver.resolve("a.example.com")
    assert res.loop and res.cname_chain == ["b.example.com"]
    long = {f"h{n}.example.com": {"CNAME": [f"h{n + 1}.example.com"]} for n in range(50)}
    res = await make(long, {})[0].resolve("h0.example.com")
    assert len(res.cname_chain) == HostResolver.MAX_HOPS


async def test_out_of_scope_resolution_is_isolated():
    resolver, *_ = make({}, {"in.example.com": ["10.0.0.5"], "out.example.com": ["203.0.113.9"]}, cidrs=("10.0.0.0/8",))
    results = await resolver.resolve_all(
        [Candidate(name="in.example.com", origin="ct"), Candidate(name="out.example.com", origin="wordlist")]
    )
    assert [r.status for r in results] == ["resolved", "out_of_scope"]
    assert [r.origin for r in results] == ["ct", "wordlist"]


async def test_timeouts_are_failed_not_nxdomain():
    resolver, *_ = make({"slow.example.com": {"A": ["1.1.1.1"]}}, {})
    resolver.client.failures[("slow.example.com", "A")] = "timeout"
    assert (await resolver.resolve("slow.example.com")).status == "failed"


async def test_wildcard_detection():
    resolver, *_ = make({}, {})
    assert await resolver.wildcard_addresses(D) == set()

    class Wild(FakeContext):
        async def resolve(self, host):
            return ["192.0.2.7"] if host.endswith("." + D) else []

    resolver.ctx = Wild(make_guard(D))
    assert await resolver.wildcard_addresses(D) == {"192.0.2.7"}


async def test_many_candidates_respect_concurrency():
    peak = 0
    active = 0

    class Counting(FakeContext):
        async def resolve(self, host):
            nonlocal peak, active
            active += 1
            peak = max(peak, active)
            import asyncio

            await asyncio.sleep(0)
            active -= 1
            return []

    resolver = HostResolver(Counting(make_guard(D)), FakeDnsClient({}), concurrency=5)
    await resolver.resolve_all([Candidate(name=f"h{n}.example.com", origin="wordlist") for n in range(300)])
    assert peak <= 5


TABLE = FingerprintTable.load()


def checker(http=None):
    return TakeoverChecker(TABLE, TakeoverProbe(http))


@respx.mock(assert_all_called=False)
async def test_s3_unclaimed_bucket_matches():
    respx.get("https://shop.example.com/").mock(
        return_value=httpx.Response(404, text="<Code>NoSuchBucket</Code> The specified bucket does not exist")
    )
    match = await checker().check("shop.example.com", ["b.s3.amazonaws.com"], "noanswer")
    assert match and match.service == "AWS S3" and match.verdict == "vulnerable" and match.evidence == "http"


@respx.mock(assert_all_called=False)
async def test_healthy_body_gives_no_match():
    respx.get("https://shop.example.com/").mock(return_value=httpx.Response(200, text="welcome to my shop"))
    assert await checker().check("shop.example.com", ["b.s3.amazonaws.com"], "noanswer") is None


@respx.mock(assert_all_called=False)
async def test_https_failure_falls_back_to_http():
    respx.get("https://s.example.com/").mock(side_effect=httpx.ConnectError("tls"))
    respx.get("http://s.example.com/").mock(
        return_value=httpx.Response(404, text="There isn't a GitHub Pages site here.")
    )
    match = await checker().check("s.example.com", ["org.github.io"], None)
    assert match and match.service == "GitHub Pages"


@respx.mock(assert_all_called=False)
async def test_nothing_reachable_no_match():
    respx.get(url__regex=r"https?://.*").mock(side_effect=httpx.ConnectError("down"))
    assert await checker().check("s.example.com", ["org.github.io"], None) is None


async def test_azure_needs_nxdomain_target_no_http():
    match = await checker().check("app.example.com", ["x.azurewebsites.net"], "nxdomain")
    assert match and match.evidence == "nxdomain" and match.verdict == "vulnerable"
    assert await checker().check("app.example.com", ["x.azurewebsites.net"], "noanswer") is None


@respx.mock(assert_all_called=False)
async def test_edge_case_service_reports_edge_verdict():
    respx.get("https://c.example.com/").mock(
        return_value=httpx.Response(404, text="ERROR: The request could not be satisfied")
    )
    match = await checker().check("c.example.com", ["d1.cloudfront.net"], None)
    assert match and match.verdict == "edge_case"


@respx.mock(assert_all_called=False)
async def test_not_vulnerable_service_never_matches():
    route = respx.get(url__regex=r"https?://.*").mock(return_value=httpx.Response(404, text="Help Center Closed"))
    assert await checker().check("h.example.com", ["x.zendesk.com"], None) is None
    assert not route.called


async def test_no_cname_or_unknown_service_no_match():
    assert await checker().check("a.example.com", [], None) is None
    assert await checker().check("a.example.com", ["x.unknown-service.test"], "nxdomain") is None


@respx.mock(assert_all_called=False)
async def test_huge_and_hostile_body_is_capped():
    respx.get("https://shop.example.com/").mock(
        return_value=httpx.Response(200, text="x" * 500_000 + "The specified bucket does not exist")
    )
    assert (
        await checker().check("shop.example.com", ["b.s3.amazonaws.com"], None) is None
    )  # marker is past the 64 KB cap


@respx.mock(assert_all_called=False)
async def test_redirects_are_not_followed():
    route = respx.get("https://r.example.com/").mock(
        return_value=httpx.Response(301, headers={"location": "https://evil.test/"})
    )
    assert await checker().check("r.example.com", ["b.s3.amazonaws.com"], None) is None
    assert route.call_count == 1


@settings(max_examples=40, deadline=None)
@given(st.text(max_size=2000))
def test_no_takeover_claim_without_a_fingerprint_phrase(body):
    for fp in TABLE.entries:
        if fp.http_body and fp.http_body.lower() not in body.lower():
            assert not fp.matches_response(404, body)
