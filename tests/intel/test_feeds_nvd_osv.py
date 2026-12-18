"""NVD CVE 2.0 and OSV loaders."""

import io
import json
import zipfile
from pathlib import Path

import httpx
import pytest
import respx

from gva.errors import IntelUnavailable
from gva.intel.feeds import nvd as nvd_module
from gva.intel.feeds import osv as osv_module
from gva.intel.feeds.nvd import NvdLoader
from gva.intel.feeds.osv import OsvLoader
from gva.intel.store import IntelStore

FIX = Path(__file__).parent.parent / "fixtures" / "intel"
NVD_URL = NvdLoader.source.url


def page(name: str) -> httpx.Response:
    return httpx.Response(200, content=(FIX / name).read_bytes())


class Sleeper:
    def __init__(self) -> None:
        self.waits: list[float] = []

    async def __call__(self, seconds: float) -> None:
        self.waits.append(seconds)


@pytest.fixture
def store(tmp_path: Path) -> IntelStore:
    return IntelStore.open(tmp_path / "i.db")


@pytest.fixture
async def client():
    async with httpx.AsyncClient() as c:
        yield c


def q(store: IntelStore, sql: str) -> list[tuple]:  # type: ignore[type-arg]
    return list(store.conn.execute(sql))


@respx.mock
async def test_nvd_two_pages_loaded_with_pagination(client, store) -> None:  # type: ignore[no-untyped-def]
    sleeper = Sleeper()
    route = respx.get(NVD_URL).mock(side_effect=[page("nvd_page1.json"), page("nvd_page2.json")])
    snap = await NvdLoader(client, api_key="", sleep=sleeper).update(store)
    ids = [r[0] for r in q(store, "SELECT id FROM cve ORDER BY id")]
    assert ids == ["CVE-2020-0002", "CVE-2021-44228", "CVE-2022-0001"]
    assert snap.records == 3 and snap.skipped == 1
    assert route.calls[1].request.url.params["startIndex"] == "2"
    assert sleeper.waits == [6.0]


@respx.mock
async def test_nvd_prefers_v40_then_v31_then_v30(client, store) -> None:  # type: ignore[no-untyped-def]
    respx.get(NVD_URL).mock(side_effect=[page("nvd_page1.json"), page("nvd_page2.json")])
    await NvdLoader(client, api_key="", sleep=Sleeper()).update(store)
    meta = dict((r[0], r[1:]) for r in q(store, "SELECT id, cvss_version, cvss_score FROM cve_meta"))
    assert meta["CVE-2022-0001"] == ("4.0", 9.3)
    assert meta["CVE-2021-44228"] == ("3.1", 10.0)
    assert meta["CVE-2020-0002"] == ("3.0", 6.1)
    (vector,) = q(store, "SELECT cvss_vector FROM cve WHERE id='CVE-2022-0001'")[0]
    assert vector.startswith("CVSS:4.0/")


@respx.mock
async def test_nvd_extracts_cwe_and_cpe_ranges(client, store) -> None:  # type: ignore[no-untyped-def]
    respx.get(NVD_URL).mock(side_effect=[page("nvd_page1.json"), page("nvd_page2.json")])
    await NvdLoader(client, api_key="", sleep=Sleeper()).update(store)
    cwes = q(store, "SELECT cwe_id FROM cve_cwe WHERE cve_id='CVE-2021-44228' ORDER BY cwe_id")
    assert cwes == [("CWE-20",), ("CWE-502",)]
    rows = q(store, "SELECT vulnerable, start_incl, end_excl FROM cve_cpe WHERE criteria LIKE '%apache:log4j%'")
    assert rows == [(1, "2.0", "2.15.0")]
    assert q(store, "SELECT vulnerable FROM cve_cpe WHERE criteria LIKE '%debian%'") == [(0,)]


@respx.mock
async def test_nvd_rejected_cve_removed_and_incremental_window(client, store) -> None:  # type: ignore[no-untyped-def]
    respx.get(NVD_URL).mock(side_effect=[page("nvd_page1.json"), page("nvd_page2.json")])
    await NvdLoader(client, api_key="", sleep=Sleeper()).update(store)
    update = {
        "totalResults": 2,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2021-44228",
                    "published": "p",
                    "descriptions": [{"lang": "en", "value": "newer text"}],
                }
            },
            {"cve": {"id": "CVE-2022-0001", "vulnStatus": "Rejected"}},
        ],
    }
    route = respx.get(NVD_URL).mock(side_effect=[httpx.Response(200, json=update)])
    await NvdLoader(client, api_key="", sleep=Sleeper()).update(store)
    # respx hands back the same route for the same URL, so its calls still hold the first
    # load's requests; the incremental update is the last call.
    assert "lastModStartDate" in route.calls.last.request.url.params
    assert q(store, "SELECT description FROM cve WHERE id='CVE-2021-44228'") == [("newer text",)]
    assert q(store, "SELECT * FROM cve WHERE id='CVE-2022-0001'") == []
    assert q(store, "SELECT * FROM cve_cpe WHERE cve_id='CVE-2021-44228'") == []


@respx.mock
async def test_nvd_429_backs_off_then_succeeds(client, store) -> None:  # type: ignore[no-untyped-def]
    sleeper = Sleeper()
    first = json.loads((FIX / "nvd_page1.json").read_text())["vulnerabilities"][:1]
    one = {"totalResults": 1, "vulnerabilities": first}
    respx.get(NVD_URL).mock(side_effect=[httpx.Response(429), httpx.Response(200, json=one)])
    snap = await NvdLoader(client, api_key="", sleep=sleeper).update(store)
    assert snap.records == 1 and sleeper.waits == [10.0]


@respx.mock
async def test_nvd_gives_up_after_repeated_429(client, store) -> None:  # type: ignore[no-untyped-def]
    respx.get(NVD_URL).respond(429)
    with pytest.raises(IntelUnavailable, match="rate limited"):
        await NvdLoader(client, api_key="", sleep=Sleeper()).update(store)


@respx.mock
async def test_nvd_api_key_header_sent_and_not_in_error_text(client, store) -> None:  # type: ignore[no-untyped-def]
    route = respx.get(NVD_URL).mock(side_effect=[httpx.Response(500)])
    with pytest.raises(IntelUnavailable) as err:
        await NvdLoader(client, api_key="s3cret-key", sleep=Sleeper()).update(store)
    assert route.calls[0].request.headers["apiKey"] == "s3cret-key"
    assert "s3cret-key" not in str(err.value)


@respx.mock
async def test_nvd_malformed_page_aborts_whole_update(client, store) -> None:  # type: ignore[no-untyped-def]
    store.conn.execute("INSERT INTO cve VALUES('CVE-2000-0001', 'p', NULL, 'old')")
    respx.get(NVD_URL).mock(side_effect=[page("nvd_page1.json"), httpx.Response(200, content=b"{not json")])
    with pytest.raises(IntelUnavailable):
        await NvdLoader(client, api_key="", sleep=Sleeper()).update(store)
    assert q(store, "SELECT id FROM cve") == [("CVE-2000-0001",)]
    assert store.snapshot("nvd") is None


@respx.mock
async def test_nvd_wrong_shape_page_rejected(client, store) -> None:  # type: ignore[no-untyped-def]
    respx.get(NVD_URL).respond(200, json=["nope"])
    with pytest.raises(IntelUnavailable):
        await NvdLoader(client, api_key="", sleep=Sleeper()).update(store)


@respx.mock
async def test_nvd_empty_first_load_is_an_error(client, store) -> None:  # type: ignore[no-untyped-def]
    respx.get(NVD_URL).respond(200, json={"totalResults": 0, "vulnerabilities": []})
    with pytest.raises(IntelUnavailable, match="no usable"):
        await NvdLoader(client, api_key="", sleep=Sleeper()).update(store)


@respx.mock
async def test_nvd_page_cap_stops_endless_paging(client, store, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(nvd_module, "MAX_PAGES", 1)
    respx.get(NVD_URL).mock(side_effect=[page("nvd_page1.json"), page("nvd_page2.json")])
    with pytest.raises(IntelUnavailable, match="too many pages"):
        await NvdLoader(client, api_key="", sleep=Sleeper()).update(store)
    assert store.snapshot("nvd") is None


def test_nvd_hostile_shapes_are_skipped_not_crashing() -> None:
    good_vector = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    v30 = {"cvssData": {"vectorString": good_vector, "baseScore": float("nan"), "baseSeverity": ["HIGH"]}}
    cpe_match = {
        "criteria": "cpe:2.3:a:x:y:*:*:*:*:*:*:*:*",
        "vulnerable": "yes",
        "versionStartIncluding": {"$gt": ""},
        "versionEndExcluding": 2,
    }
    cve = {
        "id": "CVE-2024-0001",
        "published": {"nested": True},
        "descriptions": "not a list",
        "metrics": {
            "cvssMetricV40": 5,
            "cvssMetricV31": [{"cvssData": {"vectorString": "CVSS:3.1/" + "A" * 700}}],
            "cvssMetricV30": [v30],
        },
        "weaknesses": [{"description": [{"value": "CWE-79\n"}, {"value": "CWE-89"}, "junk"]}, 7],
        "configurations": [{"nodes": [{"cpeMatch": [cpe_match]}]}, "junk"],
    }
    hostile = {"vulnerabilities": [{"cve": cve}, "junk", {"cve": {"id": "CVE-2024-0002\n"}}]}
    loader = NvdLoader(None, api_key="", sleep=Sleeper())  # type: ignore[arg-type]
    rows = loader.parse(json.dumps(hostile).encode())
    [(cve_id, _published, vector, description)] = rows["cve"]
    assert cve_id == "CVE-2024-0001" and description == ""
    assert vector == "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert rows["cve_meta"][0][1:4] == ("3.0", None, None)
    assert rows["cve_cwe"] == [("CVE-2024-0001", "CWE-89")]
    assert rows["cve_cpe"] == [("CVE-2024-0001", "cpe:2.3:a:x:y:*:*:*:*:*:*:*:*", 0, None, None, None, "2")]
    assert loader.skipped == 2


def osv_zip(files: dict[str, object]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, body in files.items():
            zf.writestr(name, body if isinstance(body, bytes) else json.dumps(body))
    return buf.getvalue()


DJANGO = {
    "id": "PYSEC-2021-1",
    "aliases": ["CVE-2021-33203", "GHSA-xxxx-yyyy-zzzz"],
    "summary": "Directory traversal in Django admindocs",
    "modified": "2021-06-01T00:00:00Z",
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "Django"},
            "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "3.2"}, {"fixed": "3.2.4"}, {"introduced": "4.0"}]},
                {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "deadbeef"}]},
            ],
        }
    ],
}
OSV_URL = "https://osv.example/{ecosystem}/all.zip"


async def load_osv(client, store, files) -> None:  # type: ignore[no-untyped-def]
    with respx.mock:
        respx.get("https://osv.example/PyPI/all.zip").respond(200, content=osv_zip(files))
        await OsvLoader(client, url_override=OSV_URL, ecosystems=("PyPI",)).update(store)


async def test_osv_zip_loaded_with_fixed_versions(client, store) -> None:  # type: ignore[no-untyped-def]
    await load_osv(client, store, {"PYSEC-2021-1.json": DJANGO})
    rows = q(store, "SELECT package, introduced, fixed FROM osv_affected ORDER BY introduced")
    assert rows == [("django", "3.2", "3.2.4"), ("django", "4.0", None)]
    (aliases,) = q(store, "SELECT aliases_json FROM osv")[0]
    assert "CVE-2021-33203" in json.loads(aliases)


async def test_osv_entry_without_affected_and_withdrawn_skipped(client, store) -> None:  # type: ignore[no-untyped-def]
    files = {
        "a.json": DJANGO,
        "b.json": {"id": "X-1", "affected": []},
        "c.json": {**DJANGO, "id": "X-2", "withdrawn": "2022-01-01T00:00:00Z"},
        "d.json": b"{broken",
        "readme.txt": b"ignored",
    }
    await load_osv(client, store, files)
    assert q(store, "SELECT id FROM osv") == [("PYSEC-2021-1",)]


async def test_osv_zip_member_count_and_size_capped(client, store, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(osv_module, "MAX_MEMBERS", 2)
    with pytest.raises(IntelUnavailable, match="too many"):
        await load_osv(client, store, {f"{i}.json": DJANGO for i in range(3)})
    monkeypatch.setattr(osv_module, "MAX_MEMBERS", 100)
    monkeypatch.setattr(osv_module, "MAX_MEMBER_BYTES", 50)
    with pytest.raises(IntelUnavailable, match="no usable"):
        await load_osv(client, store, {"big.json": DJANGO})


async def test_osv_bad_zip_raises(client, store) -> None:  # type: ignore[no-untyped-def]
    with respx.mock:
        respx.get("https://osv.example/PyPI/all.zip").respond(200, content=b"nope")
        with pytest.raises(IntelUnavailable):
            await OsvLoader(client, url_override=OSV_URL, ecosystems=("PyPI",)).update(store)
