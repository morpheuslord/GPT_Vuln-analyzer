"""Live progress from the subdomains tool: sources, names resolved, takeover and delegation checks."""

import httpx
import respx

from gva.tools.subdomains.models import SubdomainsInput
from gva.tools.subdomains.tool import SubdomainsTool
from tests.tools.dns.fakes import FakeDnsClient
from tests.tools.progress_recorder import ProgressRecorder
from tests.tools.subdomains.test_tool import CT, D, ctx, wordlist, zone


def recorded_ctx():
    context = ctx()
    recorder = ProgressRecorder(context.events)
    context._reporter = recorder.reporter
    return context, recorder


@respx.mock
async def test_stages_and_counted_tasks_end_to_end(tmp_path):
    respx.get("https://crt.sh/").mock(return_value=httpx.Response(200, json=CT))
    respx.get("https://shop.example.com/").mock(side_effect=httpx.ConnectError("refused"))
    respx.get("http://shop.example.com/").mock(side_effect=httpx.ConnectError("refused"))
    context, recorder = recorded_ctx()
    tool = SubdomainsTool(client=FakeDnsClient(zone()))
    raw = await tool.collect(SubdomainsInput(domain=D, wordlist=wordlist(tmp_path, "www", "nothere")), context)
    candidates = raw.data["candidate_count"]
    hosts = len(raw.data["hosts"])

    stages = recorder.stages()
    assert stages[0] == f"subdomains: querying certificate transparency (crt.sh) for {D}"
    for expected in (
        f"subdomains: building wordlist candidates for {D}",
        f"subdomains: {candidates} candidate name(s) for {D}",
        f"subdomains: checking {D} for wildcard DNS",
        f"subdomains: resolving {candidates} name(s)",
        f"subdomains: checking {hosts} host(s) for takeover fingerprints",
        "subdomains: checking 1 delegation(s) for dangling name servers",
    ):
        assert expected in stages
    assert any(s.startswith(f"subdomains: {hosts} host(s) confirmed") for s in stages)

    sources = recorder.final("candidate sources")
    assert sources["total"] == sources["current"] == 3  # CT, wordlist, suggested labels
    assert recorder.items("candidate sources") == ["certificate transparency", "wordlist", "suggested labels"]
    resolved = recorder.final("names resolved")
    assert resolved["total"] == resolved["current"] == candidates == 5
    assert set(recorder.items("names resolved")) == {
        "www.example.com", "shop.example.com", "app.example.com", "ns.example.com", "nothere.example.com",
    }  # fmt: skip
    takeover = recorder.final("takeover checks")
    assert takeover["total"] == takeover["current"] == hosts
    delegation = recorder.final("delegation checks")
    assert delegation["total"] == delegation["current"] == 1
    assert recorder.items("delegation checks") == ["ns.example.com -> ns-gone.example.net"]
    # shop.example.com is aliased, resolved and in scope, but answered on neither scheme.
    assert "subdomains: shop.example.com did not answer over HTTP(S)" in recorder.warnings()


@respx.mock
async def test_ct_failure_is_a_live_warning(tmp_path):
    respx.get("https://crt.sh/").mock(return_value=httpx.Response(503))
    context, recorder = recorded_ctx()
    tool = SubdomainsTool(client=FakeDnsClient(zone()))
    await tool.collect(SubdomainsInput(domain=D, wordlist=wordlist(tmp_path, "www"), probe_takeover=False), context)
    assert "subdomains: crt.sh answered HTTP 503" in recorder.warnings()
    assert recorder.final("candidate sources")["current"] == 3
    assert "takeover checks" not in recorder.tasks() and "delegation checks" not in recorder.tasks()


async def test_failed_resolutions_are_summed_in_one_warning(tmp_path):
    context, recorder = recorded_ctx()
    failures = {("nothere.example.com", "A"): "servfail", ("other.example.com", "A"): "timeout"}
    tool = SubdomainsTool(client=FakeDnsClient(zone(), failures=failures))
    inputs = SubdomainsInput(domain=D, wordlist=wordlist(tmp_path, "nothere", "other", "www"), use_ct=False)
    await tool.collect(inputs, context)
    assert "subdomains: 2 name(s) could not be resolved (timeout or server failure)" in recorder.warnings()
    assert recorder.final("names resolved")["total"] == 3


async def test_resolve_off_reports_sources_only(tmp_path):
    context, recorder = recorded_ctx()
    tool = SubdomainsTool(client=FakeDnsClient(zone()))
    inputs = SubdomainsInput(domain=D, wordlist=wordlist(tmp_path, "www"), use_ct=False, resolve=False)
    await tool.collect(inputs, context)
    assert recorder.final("candidate sources")["total"] == 2
    assert "names resolved" not in recorder.tasks()
