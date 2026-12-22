import json
import logging
import re
from pathlib import Path

import httpx
import pytest
import respx
from pydantic import SecretStr

from gva.settings import GeoSettings, load_settings
from gva.tools.geo.models import GeoReading
from gva.tools.geo.providers import (
    GeoProvider,
    GeoSourceError,
    InternetDataProvider,
    Ip2LocationProvider,
    IpGeolocationProvider,
)

FIX = Path(__file__).parent.parent.parent / "fixtures" / "geo"
KEY = "SECRETKEY123"

CASES = [
    (IpGeolocationProvider(KEY), "https://api.ipgeolocation.io/ipgeo", "ipgeolocation_ok.json"),
    (InternetDataProvider(), "https://api.internetdata.io/203.0.113.9", "internetdata_ok.json"),
    (Ip2LocationProvider(), "https://api.ip2location.io/", "ip2location_ok.json"),
]
IDS = ["ipgeolocation", "internetdata", "ip2location"]


async def lookup(provider, ip="203.0.113.9"):
    async with httpx.AsyncClient() as client:
        return await provider.lookup(ip, client)


@respx.mock
@pytest.mark.parametrize(("provider", "url", "fixture"), CASES, ids=IDS)
async def test_parses_fixture(provider, url, fixture):
    respx.get(url).respond(200, text=(FIX / fixture).read_text())
    reading = await lookup(provider)
    assert reading.country_code == "DE" and reading.asn == 64500 and 50 < reading.lat < 51
    assert reading.source == provider.name and "Frankfurt" in reading.city


@respx.mock
@pytest.mark.parametrize(("provider", "url", "fixture"), CASES, ids=IDS)
@pytest.mark.parametrize(("status", "word"), [(429, "quota"), (401, "key"), (403, "key"), (500, "500"), (503, "503")])
async def test_http_errors(provider, url, fixture, status, word):
    respx.get(url).respond(status, text="nope")
    with pytest.raises(GeoSourceError, match=word):
        await lookup(provider)


@respx.mock
@pytest.mark.parametrize(("provider", "url", "fixture"), CASES, ids=IDS)
async def test_html_and_non_object_bodies_rejected(provider, url, fixture):
    respx.get(url).respond(200, text=(FIX / "provider_page.html").read_text())
    with pytest.raises(GeoSourceError, match="not JSON"):
        await lookup(provider)
    respx.get(url).respond(200, text="[1,2]")
    with pytest.raises(GeoSourceError, match="shape"):
        await lookup(provider)


@respx.mock
@pytest.mark.parametrize(("provider", "url", "fixture"), CASES, ids=IDS)
async def test_timeout_and_connect_errors(provider, url, fixture):
    respx.get(url).mock(side_effect=httpx.ReadTimeout("slow"))
    with pytest.raises(GeoSourceError, match="timed out"):
        await lookup(provider)
    respx.get(url).mock(side_effect=httpx.ConnectError("refused"))
    with pytest.raises(GeoSourceError, match="network"):
        await lookup(provider)


@respx.mock
async def test_key_never_in_error_text():
    respx.get("https://api.ipgeolocation.io/ipgeo").mock(side_effect=httpx.ConnectError(f"failed apiKey={KEY}"))
    with pytest.raises(GeoSourceError) as exc:
        await lookup(IpGeolocationProvider(KEY))
    assert KEY not in str(exc.value)


@respx.mock
async def test_ip2location_key_optional():
    route = respx.get("https://api.ip2location.io/").respond(200, text=(FIX / "ip2location_ok.json").read_text())
    await lookup(Ip2LocationProvider())
    assert "key" not in route.calls[0].request.url.params
    await lookup(Ip2LocationProvider("K"))
    assert route.calls[1].request.url.params["key"] == "K"


@respx.mock
async def test_ipv6_target():
    respx.get("https://api.ip2location.io/").respond(200, text=(FIX / "ip2location_ipv6.json").read_text())
    reading = await lookup(Ip2LocationProvider(), "2001:db8::1")
    assert reading.country_code == "NL"


def test_missing_fields_become_none():
    reading = Ip2LocationProvider().parse({})
    assert reading == GeoReading(source="ip2location")


@pytest.mark.parametrize(
    ("lat", "lon"),
    [(91, 10), (10, 181), ("x", "y"), (float("nan"), 5), (None, 5), (0, 0), ("0", "0"), (float("inf"), 1)],
)
def test_bad_coordinates_discarded(lat, lon):
    reading = GeoReading(source="s", country_code="de", lat=lat, lon=lon)
    assert reading.lat is None and reading.lon is None and reading.country_code == "DE"


def test_null_island_fixture_dropped():
    payload = json.loads((FIX / "ipgeolocation_nullisland.json").read_text())
    reading = IpGeolocationProvider(KEY).parse(payload)
    assert reading.lat is None and reading.country_code == "DE"


@pytest.mark.parametrize("asn", ["AS64500", "as64500", 64500, "64500"])
def test_asn_forms_normalised(asn):
    assert GeoReading(source="s", asn=asn).asn == 64500


@pytest.mark.parametrize("asn", [-1, 0, 2**33, "junk", "", None, "AS"])
def test_bad_asn_dropped(asn):
    assert GeoReading(source="s", asn=asn).asn is None


def test_bad_country_codes_dropped():
    bad = ("", "USA", "1", "<script>", None, 5)
    assert all(GeoReading(source="s", country_code=c).country_code is None for c in bad)


def test_internetdata_loc_string():
    assert InternetDataProvider().parse({"loc": "50.1,8.6", "country": "de"}).lat == 50.1


def test_available_providers_follow_settings_keys():
    assert [p.name for p in GeoProvider.available(None)] == ["internetdata", "ip2location"]
    assert [p.name for p in GeoProvider.available(GeoSettings())] == ["internetdata", "ip2location"]
    assert next(p.name for p in GeoProvider.available(GeoSettings(geoip_api_key=SecretStr("")))) == "internetdata"
    providers = GeoProvider.available(GeoSettings(geoip_api_key=SecretStr("k"), ip2location_api_key=SecretStr("j")))
    assert [p.name for p in providers] == ["ipgeolocation", "internetdata", "ip2location"]
    assert all(p.api_key is None or isinstance(p.api_key, SecretStr) for p in providers)
    assert "k" not in repr(providers[0].api_key)


def test_legacy_env_names_reach_geo_settings(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)  # no stray .env or gva.toml
    monkeypatch.delenv("GVA_GEO__GEOIP_API_KEY", raising=False)
    monkeypatch.setenv("GEOIP_API_KEY", "legacy-key")
    providers = GeoProvider.available(load_settings().geo)
    assert providers[0].name == "ipgeolocation" and providers[0].secret() == "legacy-key"


@respx.mock
async def test_request_log_never_holds_the_key(caplog):
    respx.get("https://api.ipgeolocation.io/ipgeo").respond(200, text=(FIX / "ipgeolocation_ok.json").read_text())
    respx.get("https://api.ip2location.io/").respond(200, text=(FIX / "ip2location_ok.json").read_text())
    with caplog.at_level(logging.DEBUG):
        await lookup(IpGeolocationProvider(KEY))
        await lookup(Ip2LocationProvider(KEY))
    logged_hosts = set(re.findall(r"https?://([^/\s:?#'\"]+)", caplog.text))
    assert {"api.ipgeolocation.io", "api.ip2location.io"} <= logged_hosts
    assert KEY not in caplog.text
