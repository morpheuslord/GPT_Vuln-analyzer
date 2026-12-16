"""KEV, EPSS, CWE, CAPEC and ExploitDB loaders against small fixtures."""

import gzip
import io
import json
import zipfile
from pathlib import Path

import httpx
import pytest
import respx

from gva.errors import IntelUnavailable
from gva.intel.feeds.capec import CapecLoader
from gva.intel.feeds.cwe import CweLoader
from gva.intel.feeds.epss import EpssLoader
from gva.intel.feeds.exploitdb import ExploitDbLoader
from gva.intel.feeds.kev import KevLoader
from gva.intel.store import IntelStore

FIX = Path(__file__).parent.parent / "fixtures" / "intel"


def fixture(name: str) -> bytes:
    return (FIX / name).read_bytes()


def zipped(data: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("cwec.xml", data)
    return buf.getvalue()


@pytest.fixture
def store(tmp_path: Path) -> IntelStore:
    return IntelStore.open(tmp_path / "i.db")


@pytest.fixture
async def client():
    async with httpx.AsyncClient() as c:
        yield c


async def run(loader_cls, client, store, body: bytes):  # type: ignore[no-untyped-def]
    with respx.mock:
        respx.get(loader_cls.source.url).respond(200, content=body)
        return await loader_cls(client).update(store)


def rows(store: IntelStore, sql: str) -> list[tuple]:  # type: ignore[type-arg]
    return list(store.conn.execute(sql))


async def test_kev_loads_ids_and_dates(client, store) -> None:  # type: ignore[no-untyped-def]
    snap = await run(KevLoader, client, store, fixture("kev.json"))
    assert rows(store, "SELECT id, added FROM kev ORDER BY id") == [
        ("CVE-2021-44228", "2021-12-10"),
        ("CVE-2022-22965", "2022-04-04"),
    ]
    assert snap.skipped == 2


async def test_kev_wrong_shape_raises(client, store) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(IntelUnavailable):
        await run(KevLoader, client, store, b"[1, 2, 3]")


async def test_epss_loads_score_percentile_and_date(client, store) -> None:  # type: ignore[no-untyped-def]
    await run(EpssLoader, client, store, gzip.compress(fixture("epss.csv")))
    assert rows(store, "SELECT score, percentile, date FROM epss WHERE id='CVE-2021-44228'") == [
        (0.97565, 0.9999, "2026-12-15T00:00:00Z")
    ]


async def test_epss_rejects_scores_outside_0_1_and_skips_bad_rows(client, store) -> None:  # type: ignore[no-untyped-def]
    snap = await run(EpssLoader, client, store, gzip.compress(fixture("epss.csv")))
    assert snap.records == 3 and snap.skipped == 3


async def test_epss_without_header_raises(client, store) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(IntelUnavailable):
        await run(EpssLoader, client, store, gzip.compress(b"hello\nworld\n"))


async def test_cwe_parses_weaknesses_and_normalises_ids(client, store) -> None:  # type: ignore[no-untyped-def]
    snap = await run(CweLoader, client, store, zipped(fixture("cwec.xml")))
    assert [r[0] for r in rows(store, "SELECT id FROM cwe ORDER BY id")] == ["CWE-79", "CWE-89"]
    assert snap.skipped == 1


async def test_cwe_xml_with_external_entity_is_rejected(client, store) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(IntelUnavailable):
        await run(CweLoader, client, store, zipped(fixture("xxe.xml")))
    assert rows(store, "SELECT * FROM cwe") == []


async def test_cwe_garbage_xml_raises(client, store) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(IntelUnavailable):
        await run(CweLoader, client, store, zipped(b"<<<not xml"))


async def test_capec_links_cwes(client, store) -> None:  # type: ignore[no-untyped-def]
    await run(CapecLoader, client, store, fixture("capec.xml"))
    (cwes,) = rows(store, "SELECT cwe_json FROM capec WHERE id='CAPEC-63'")[0]
    assert json.loads(cwes) == ["CWE-79", "CWE-80"]


async def test_exploitdb_one_row_per_cve_and_blank_codes_skipped(client, store) -> None:  # type: ignore[no-untyped-def]
    snap = await run(ExploitDbLoader, client, store, fixture("files_exploits.csv"))
    got = rows(store, "SELECT edb_id, cve_id FROM exploitdb ORDER BY edb_id, cve_id")
    assert got == [("50592", "CVE-2021-44228"), ("51000", "CVE-2022-0001"), ("51000", "CVE-2022-0847")]
    assert snap.skipped == 1


async def test_empty_feed_is_error_not_wipe(client, store) -> None:  # type: ignore[no-untyped-def]
    await run(KevLoader, client, store, fixture("kev.json"))
    with pytest.raises(IntelUnavailable):
        await run(KevLoader, client, store, b'{"vulnerabilities": []}')
    assert len(rows(store, "SELECT * FROM kev")) == 2


async def test_huge_description_truncated(client, store) -> None:  # type: ignore[no-untyped-def]
    csv_text = "id,description,codes\n1," + "é" * 10_000 + ",CVE-2020-0001\n"
    await run(ExploitDbLoader, client, store, csv_text.encode())
    (title,) = rows(store, "SELECT title FROM exploitdb")[0]
    assert len(title) == 4000
