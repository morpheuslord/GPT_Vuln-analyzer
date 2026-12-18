"""FeedLoader: safe downloads and all-or-nothing loading."""

import gzip
import io
import zipfile
from pathlib import Path
from typing import ClassVar

import httpx
import pytest
import respx

from gva.errors import IntelUnavailable
from gva.intel.feeds.base import FeedLoader, FeedSource, Rows
from gva.intel.store import IntelStore

URL = "https://feeds.example/data"


class StubLoader(FeedLoader):
    source = FeedSource(name="stub", url=URL, max_bytes=1024, max_expanded_bytes=4096, kind="json")
    columns: ClassVar[dict[str, tuple[str, ...]]] = {"kev": ("id", "added")}
    primary = "kev"

    def parse(self, payload: bytes) -> Rows:
        if payload == b"explode":
            raise ValueError("bad feed")
        return {"kev": [(line, "d") for line in payload.decode().split()]}


class GzLoader(StubLoader):
    source = FeedSource(name="gz", url=URL, max_bytes=100_000, max_expanded_bytes=4096, kind="csv-gz")


class ZipLoader(StubLoader):
    source = FeedSource(name="zip", url=URL, max_bytes=100_000, max_expanded_bytes=4096, kind="xml-zip")


@pytest.fixture
def store(tmp_path: Path) -> IntelStore:
    return IntelStore.open(tmp_path / "i.db")


@pytest.fixture
async def client():
    async with httpx.AsyncClient() as c:
        yield c


@respx.mock
async def test_update_records_sha256_and_count(store: IntelStore, client: httpx.AsyncClient) -> None:
    respx.get(URL).respond(200, content=b"CVE-2020-0001 CVE-2020-0002")
    snap = await StubLoader(client).update(store)
    assert snap.records == 2 and len(snap.sha256) == 64
    assert store.snapshot("stub") == snap


async def test_fetch_rejects_http_url(client: httpx.AsyncClient) -> None:
    with pytest.raises(IntelUnavailable, match="non-https"):
        await StubLoader(client, url_override="http://feeds.example/data").fetch()


@respx.mock
async def test_fetch_rejects_redirect_to_http(client: httpx.AsyncClient) -> None:
    respx.get(URL).respond(302, headers={"location": "http://evil.example/x"})
    with pytest.raises(IntelUnavailable, match="non-https"):
        await StubLoader(client).fetch()


@respx.mock
async def test_redirect_loop_gives_up(client: httpx.AsyncClient) -> None:
    respx.get(URL).respond(302, headers={"location": URL})
    with pytest.raises(IntelUnavailable, match="redirects"):
        await StubLoader(client).fetch()


@respx.mock
async def test_fetch_enforces_max_bytes(client: httpx.AsyncClient) -> None:
    respx.get(URL).respond(200, content=b"a" * 2_000_000)
    with pytest.raises(IntelUnavailable, match="larger"):
        await StubLoader(client).fetch()


@respx.mock
async def test_http_error_status_and_network_error(client: httpx.AsyncClient) -> None:
    respx.get(URL).respond(503)
    with pytest.raises(IntelUnavailable, match="503"):
        await StubLoader(client).fetch()
    respx.get(URL).mock(side_effect=httpx.ConnectError("down"))
    with pytest.raises(IntelUnavailable, match="network error"):
        await StubLoader(client).fetch()


@respx.mock
async def test_gzip_bomb_rejected_by_expansion_cap(client: httpx.AsyncClient) -> None:
    respx.get(URL).respond(200, content=gzip.compress(b"0" * 10_000_000))
    with pytest.raises(IntelUnavailable, match="expands"):
        await GzLoader(client).fetch()


@respx.mock
async def test_zip_bomb_and_bad_zip_rejected(client: httpx.AsyncClient) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.xml", b"0" * 5_000_000)
    respx.get(URL).respond(200, content=buf.getvalue())
    with pytest.raises(IntelUnavailable, match="expands"):
        await ZipLoader(client).fetch()
    respx.get(URL).respond(200, content=b"not a zip")
    with pytest.raises(IntelUnavailable, match="decompress"):
        await ZipLoader(client).fetch()


@respx.mock
async def test_failed_update_keeps_previous_snapshot(store: IntelStore, client: httpx.AsyncClient) -> None:
    respx.get(URL).respond(200, content=b"CVE-2020-0001")
    first = await StubLoader(client).update(store)
    respx.get(URL).respond(200, content=b"explode")
    with pytest.raises(IntelUnavailable, match="parse"):
        await StubLoader(client).update(store)
    assert [r[0] for r in store.conn.execute("SELECT id FROM kev")] == ["CVE-2020-0001"]
    assert store.snapshot("stub") == first


@respx.mock
async def test_empty_feed_does_not_wipe_table(store: IntelStore, client: httpx.AsyncClient) -> None:
    respx.get(URL).respond(200, content=b"CVE-2020-0001")
    await StubLoader(client).update(store)
    respx.get(URL).respond(200, content=b"   ")
    with pytest.raises(IntelUnavailable, match="no usable"):
        await StubLoader(client).update(store)
    assert store.conn.execute("SELECT COUNT(*) FROM kev").fetchone()[0] == 1


def test_clip_caps_length() -> None:
    assert len(FeedLoader.clip("x" * 10_000)) == 4000
