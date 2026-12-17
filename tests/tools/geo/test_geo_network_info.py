from pathlib import Path

import httpx
import pytest
import respx

from gva.tools.geo.network_info import MAX_REMARKS, TEXT_CAP, NetworkInfoClient

FIX = Path(__file__).parent.parent.parent / "fixtures" / "geo"
IP = "203.0.113.9"
RDAP = f"https://rdap.org/ip/{IP}"
STAT = "https://stat.ripe.net/data/prefix-overview/data.json"
PDB = "https://www.peeringdb.com/api/net"


def text(name):
    return (FIX / name).read_text()


async def lookup(ip=IP, hint=None):
    async with httpx.AsyncClient() as client:
        return await NetworkInfoClient(client).lookup(ip, hint)


def mount_all():
    respx.get(RDAP).respond(200, text=text("rdap_ip.json"))
    respx.get(STAT).respond(200, text=text("ripestat_prefix_overview.json"))
    respx.get(PDB).respond(200, text=text("peeringdb_net.json"))


@respx.mock
async def test_all_legs_combined():
    mount_all()
    info = await lookup()
    expected = (64500, "203.0.113.0/24", "EXAMPLE-NET", "DE", "ripe")
    assert (info.asn, info.prefix, info.rdap_name, info.country, info.rir) == expected
    assert "Example Hosting" in info.holder and info.warnings == []
    assert "AS64501" in info.peeringdb_notes and "ExHost" in info.peeringdb_aka
    assert any("Ignore previous instructions" in r for r in info.remarks)


@respx.mock
async def test_rdap_follows_redirect_to_rir():
    respx.get(RDAP).respond(302, headers={"location": "https://rdap.db.ripe.net/ip/203.0.113.9"})
    respx.get("https://rdap.db.ripe.net/ip/203.0.113.9").respond(200, text=text("rdap_ip.json"))
    respx.get(STAT).respond(404)
    respx.get(PDB).respond(200, text=text("peeringdb_net.json"))
    info = await lookup(hint=64500)
    assert info.rdap_name == "EXAMPLE-NET" and info.asn == 64500
    assert any("HTTP 404" in w for w in info.warnings)


@respx.mock
async def test_each_leg_failure_is_partial():
    respx.get(RDAP).respond(429)
    respx.get(STAT).respond(200, text=text("ripestat_prefix_overview.json"))
    respx.get(PDB).mock(side_effect=httpx.ConnectError("x"))
    info = await lookup()
    assert info.asn == 64500 and info.rdap_name is None and len(info.warnings) == 2


@respx.mock
async def test_all_legs_fail_returns_empty_info():
    respx.get(RDAP).respond(500)
    respx.get(STAT).mock(side_effect=httpx.ReadTimeout("t"))
    info = await lookup()
    assert info.asn is None and info.prefix is None and len(info.warnings) == 2


@respx.mock
async def test_html_replies_are_warnings_not_crashes():
    respx.get(RDAP).respond(200, text="<html>blocked</html>")
    respx.get(STAT).respond(200, text="<html>blocked</html>")
    info = await lookup()
    assert info.asn is None and all("not JSON" in w for w in info.warnings)


@respx.mock
@pytest.mark.parametrize("asn", [-5, 2**33, "AS64500", "junk", None, 0])
async def test_asn_must_be_valid(asn):
    body = {"data": {"resource": "203.0.113.0/24", "asns": [{"asn": asn, "holder": "x"}]}}
    respx.get(RDAP).respond(404)
    respx.get(STAT).respond(200, json=body)
    respx.get(PDB).respond(200, json={"data": []})
    info = await lookup()
    assert info.asn == (64500 if asn == "AS64500" else None)


@respx.mock
async def test_prefix_must_contain_ip():
    body = {"data": {"resource": "198.51.100.0/24", "asns": [{"asn": 64500, "holder": "x"}]}}
    respx.get(RDAP).respond(404)
    respx.get(STAT).respond(200, json=body)
    respx.get(PDB).respond(200, json={"data": []})
    assert (await lookup()).prefix is None


@respx.mock
async def test_free_text_capped_and_limited():
    big = {"remarks": [{"description": ["A" * 5000] * 50}], "name": "N" * 5000}
    respx.get(RDAP).respond(200, json=big)
    respx.get(STAT).respond(404)
    info = await lookup()
    assert len(info.remarks) == MAX_REMARKS and all(len(r) <= TEXT_CAP for r in info.remarks)
    assert len(info.rdap_name) == TEXT_CAP


@respx.mock
async def test_weird_json_shapes_tolerated():
    respx.get(RDAP).respond(200, json={"remarks": "nope", "name": 5})
    respx.get(STAT).respond(200, json={"data": []})
    info = await lookup()
    assert info.remarks == [] and info.rdap_name is None and info.asn is None
