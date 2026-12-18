"""Live progress from the geo tool: targets resolved, addresses and provider lookups counted, failures warned."""

from pathlib import Path
from types import SimpleNamespace

import httpx
import respx

from gva.tools.geo.models import GeoInputs
from gva.tools.geo.providers import InternetDataProvider, Ip2LocationProvider
from gva.tools.geo.tool import GeoTool
from tests.tools.progress_recorder import ProgressRecorder

FIX = Path(__file__).parent.parent.parent / "fixtures" / "geo"
IP = "93.184.216.34"
KEY = "SECRETKEY123"


def fx(name):
    return (FIX / name).read_text().replace("203.0.113", "93.184.216")


class Guard:
    def check_target(self, target):
        try:
            __import__("ipaddress").ip_address(target)
            return SimpleNamespace(kind="ip", value=target, host=None, port=None)
        except ValueError:
            return SimpleNamespace(kind="domain", value=target, host=target, port=None)


def make_ctx(recorder, resolved=(IP,)):
    async def resolve(host):
        return list(resolved)

    return SimpleNamespace(guard=Guard(), resolve=resolve, progress=recorder.reporter)


async def no_rdns(ip):
    return None


def mount(ip=IP):
    respx.get(f"https://api.internetdata.io/{ip}").respond(200, text=fx("internetdata_ok.json"))
    respx.get("https://api.ip2location.io/").respond(200, text=fx("ip2location_ok.json"))
    respx.get(f"https://rdap.org/ip/{ip}").respond(200, text=fx("rdap_ip.json"))
    respx.get("https://stat.ripe.net/data/prefix-overview/data.json").respond(
        200, text=fx("ripestat_prefix_overview.json")
    )
    respx.get("https://www.peeringdb.com/api/net").respond(200, text=fx("peeringdb_net.json"))


def tool():
    return GeoTool(providers=[InternetDataProvider(), Ip2LocationProvider(api_key=KEY)], reverse=no_rdns)


@respx.mock
async def test_targets_addresses_and_lookups_are_counted():
    mount()
    recorder = ProgressRecorder()
    # A name and its own address lead to one lookup; the private address is never sent anywhere.
    targets = ["web.example.com", IP, "10.1.2.3"]
    await tool().collect(GeoInputs(targets=targets), make_ctx(recorder))

    stages = recorder.stages()
    assert stages[0] == "geo: checking and resolving 3 target(s)"
    assert "geo: asking 2 source(s) (internetdata, ip2location) about 1 public address(es) of 2" in stages
    resolved = recorder.final("targets resolved")
    assert resolved["total"] == resolved["current"] == 3 and recorder.items("targets resolved") == targets
    addresses = recorder.final("addresses")
    assert addresses["total"] == addresses["current"] == 2
    assert set(recorder.items("addresses")) == {IP, "10.1.2.3"}
    lookups = recorder.final("provider lookups")
    assert lookups["total"] == lookups["current"] == 2
    assert set(recorder.items("provider lookups")) == {f"internetdata: {IP}", f"ip2location: {IP}"}
    assert recorder.warnings() == []


@respx.mock
async def test_source_failures_are_warnings_without_keys():
    respx.get(f"https://api.internetdata.io/{IP}").respond(429)
    respx.get("https://api.ip2location.io/").mock(side_effect=httpx.ConnectTimeout("slow"))
    respx.get(f"https://rdap.org/ip/{IP}").respond(500)
    respx.get("https://stat.ripe.net/data/prefix-overview/data.json").respond(500)
    recorder = ProgressRecorder()
    await tool().collect(GeoInputs(targets=[IP]), make_ctx(recorder))

    warnings = recorder.warnings()
    assert f"geo: internetdata: quota exceeded (HTTP 429) for {IP}" in warnings
    assert f"geo: ip2location: timed out for {IP}" in warnings
    assert any(w.startswith("geo: rdap") for w in warnings) and any(w.startswith("geo: ripestat") for w in warnings)
    assert recorder.final("provider lookups")["current"] == 2  # a failed lookup still counts as done
    assert not any(KEY in e.message or KEY in str(e.data) for e in recorder.events)
