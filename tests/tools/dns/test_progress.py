"""Live progress from the dns tool: one stage per phase, counted tasks, warnings for failed queries."""

import httpx
import respx

from gva.tools.dns.mailchecks import DkimCheck
from gva.tools.dns.models import DnsInput
from gva.tools.dns.observation import RECORD_TYPES
from gva.tools.dns.tool import DnsTool
from tests.tools.dns.fakes import FakeDnsClient
from tests.tools.dns.test_tool import D, ctx, zone
from tests.tools.progress_recorder import ProgressRecorder


def recorded_ctx():
    context = ctx()
    recorder = ProgressRecorder(context.events)
    context._reporter = recorder.reporter  # unthrottled, so every step shows
    return context, recorder


@respx.mock
async def test_every_phase_has_a_stage_and_every_loop_a_finished_task():
    respx.get(f"https://mta-sts.{D}/.well-known/mta-sts.txt").mock(return_value=httpx.Response(404))
    context, recorder = recorded_ctx()
    await DnsTool(client=FakeDnsClient(zone())).collect(DnsInput(domain=D), context)

    stages = recorder.stages()
    assert stages[0] == f"dns: querying {len(RECORD_TYPES)} record types for {D}"
    for expected in (
        "dns: checking 2 name server(s)",
        f"dns: following SPF for {D}",
        f"dns: reading DMARC for {D}",
        f"dns: probing {len(DkimCheck.COMMON_SELECTORS)} DKIM selector(s)",
        f"dns: checking MTA-STS for {D}",
        "dns: trying zone transfers on 2 server address(es)",
        "dns: reverse lookups for 1 address(es)",
    ):
        assert expected in stages
    assert stages[-1].startswith(f"dns: {D} done, ")

    totals = {
        "record types": len(RECORD_TYPES),
        "name servers": 2,
        "DKIM selectors": len(DkimCheck.COMMON_SELECTORS),
        "zone transfers": 2,
        "PTR lookups": 1,
    }
    for task, total in totals.items():
        final = recorder.final(task)
        assert final["total"] == total and final["current"] == total, task
    assert set(recorder.items("name servers")) == {"ns1.example.com", "ns2.example.net"}
    assert recorder.items("PTR lookups") == ["192.0.2.10"]
    spf = recorder.final("SPF lookups")
    assert spf["total"] is None and spf["current"] == 1 and recorder.items("SPF lookups") == ["_spf.vendor.test"]


async def test_failed_record_types_are_warned_about():
    context, recorder = recorded_ctx()
    client = FakeDnsClient(zone(), failures={(D, "CAA"): "timeout", (D, "DS"): "servfail"})
    await DnsTool(client=client).collect(
        DnsInput(domain=D, check_mta_sts=False, zone_transfer=False, probe_dkim=False), context
    )
    warnings = recorder.warnings()
    assert f"dns: CAA query for {D} failed (timeout)" in warnings
    assert f"dns: DS query for {D} failed (servfail)" in warnings
    assert recorder.final("record types")["current"] == len(RECORD_TYPES)
    assert "zone transfers" not in recorder.tasks() and "DKIM selectors" not in recorder.tasks()


async def test_a_silent_name_server_is_warned_about():
    context, recorder = recorded_ctx()
    client = FakeDnsClient(zone(), authoritative={"192.0.2.53": None})
    await DnsTool(client=client).collect(
        DnsInput(domain=D, check_mta_sts=False, zone_transfer=False, probe_dkim=False), context
    )
    assert "dns: name server ns1.example.com did not answer" in recorder.warnings()
