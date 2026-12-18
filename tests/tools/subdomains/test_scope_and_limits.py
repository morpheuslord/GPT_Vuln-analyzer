"""Scope, rate limits and hostile crt.sh data in the subdomains tool.

Every candidate is resolved through the real ``RunContext.resolve`` (with ``check_resolved``)
before anything else; HTTP takeover probes need the host's URL to pass ``check_target`` too.
"""

import httpx
import respx

from gva.tools.subdomains.models import SubdomainsInput
from gva.tools.subdomains.sources import CrtShSource
from gva.tools.subdomains.tool import SubdomainsTool
from tests.tools.dns.fakes import FakeContext, FakeDnsClient, make_guard

D = "example.com"


def zone():
    return {
        "shop.example.com": {"CNAME": ["bucket.s3.amazonaws.com."]},
        "pages.example.com": {"CNAME": ["org.github.io."]},
        "app.example.com": {"CNAME": ["ghost-app.azurewebsites.net."]},
    }


ADDRESSES = {"shop.example.com": ["192.0.2.60"], "pages.example.com": ["192.0.2.61"]}
CT = [{"name_value": "shop.example.com\npages.example.com\napp.example.com"}]


async def run(guard, **inputs):
    tool = SubdomainsTool(client=FakeDnsClient(zone()))
    raw = await tool.collect(SubdomainsInput(domain=D, use_wordlist=False, **inputs), FakeContext(guard, ADDRESSES))
    return tool, raw, tool.analyse(raw)


# Bare @respx.mock starts the global router, the one respx.get() adds routes to. With arguments it would
# start a separate router and every request would come back as not mocked.
@respx.mock
async def test_apex_only_scope_never_fetches_subdomains_but_still_checks_dns_fingerprints():
    respx.get("https://crt.sh/").mock(return_value=httpx.Response(200, json=CT))
    shop = respx.get(url__regex=r"https?://(shop|pages)\.example\.com/").mock(
        return_value=httpx.Response(404, text="The specified bucket does not exist")
    )
    _, _, report = await run(make_guard(D))
    assert not shop.called
    takeovers = {f.subject for f in report.findings if f.rule_id == "GVA-SUB-TAKEOVER-001"}
    assert takeovers == {"app.example.com"}  # NXDOMAIN-type fingerprint needs no HTTP
    assert any("not fetched over HTTP" in w for w in report.warnings)


@respx.mock
async def test_max_hosts_caps_http_probes():
    respx.get("https://crt.sh/").mock(return_value=httpx.Response(200, json=CT))
    route = respx.get(url__regex=r"https://(shop|pages)\.example\.com/").mock(
        return_value=httpx.Response(200, text="hello")
    )
    await run(make_guard(D, "*.example.com", max_hosts=1))
    assert route.call_count == 1


@respx.mock
async def test_http_port_outside_scope_is_not_used():
    respx.get("https://crt.sh/").mock(return_value=httpx.Response(200, json=[{"name_value": "pages.example.com"}]))
    https = respx.get("https://pages.example.com/").mock(side_effect=httpx.ConnectError("tls"))
    http = respx.get("http://pages.example.com/").mock(
        return_value=httpx.Response(404, text="There isn't a GitHub Pages site here.")
    )
    _, _, report = await run(make_guard(D, "*.example.com", ports=(443, 53)))
    assert https.called and not http.called
    assert "GVA-SUB-TAKEOVER-001" not in {f.rule_id for f in report.findings}


@respx.mock
async def test_unresolvable_candidates_do_not_crash_the_run():
    # Real RunContext.resolve raises ToolUnavailable for a name with no address; that is just "not found".
    respx.get("https://crt.sh/").mock(return_value=httpx.Response(200, json=[{"name_value": "nothing.example.com"}]))
    tool = SubdomainsTool(client=FakeDnsClient({}))
    raw = await tool.collect(
        SubdomainsInput(domain=D, use_wordlist=False), FakeContext(make_guard(D, "*.example.com"), {})
    )
    summary = next(f for f in tool.analyse(raw).facts if f.fact_id == "sub:summary").value
    assert summary["confirmed"] == 0 and summary["unconfirmed_guesses"] == 1


async def test_recheck_has_nothing_to_say_without_resolution():
    from gva.core.evidence import Severity
    from gva.core.findings import Claim

    tool, raw, report = await run(make_guard(D, "*.example.com"), use_ct=False, resolve=False)
    claim = Claim(
        reasoning="r", subject="www.example.com", title="host", evidence_refs=[], severity=Severity.LOW, confidence=0.5
    )
    assert tool.recheck(claim, report, raw) is None


@respx.mock
async def test_crtsh_deeply_nested_json_is_a_warning():
    respx.get("https://crt.sh/").mock(return_value=httpx.Response(200, content=b"[" * 200_000 + b"]" * 200_000))
    result = await CrtShSource().names(D)
    assert result.candidates == [] and result.warnings


@respx.mock
async def test_crtsh_garbage_idn_and_wildcard_names():
    rows = [
        {
            "name_value": "*.*.example.com\n*.evil.test\nbücher.example.com\n"
            "xn--bcher-kva.example.com\nwww.example.com\n"
        },
        {"name_value": "a\u202eb.example.com\nwww.example.com\u0000\n\ttab.example.com\nexample.com.evil.test"},
        {"name_value": "x" * 10_000 + ".example.com", "common_name": None},
    ]
    respx.get("https://crt.sh/").mock(return_value=httpx.Response(200, json=rows))
    result = await CrtShSource().names(D)
    assert [c.name for c in result.candidates] == ["tab.example.com", "www.example.com", "xn--bcher-kva.example.com"]
    assert result.wildcards == []


@respx.mock
async def test_crtsh_name_count_is_capped(monkeypatch):
    monkeypatch.setattr(CrtShSource, "MAX_NAMES", 5)
    rows = [{"name_value": "\n".join(f"h{n}.example.com" for n in range(50))}]
    respx.get("https://crt.sh/").mock(return_value=httpx.Response(200, json=rows))
    result = await CrtShSource().names(D)
    assert len(result.candidates) == 5 and result.warnings
