"""Intel feeds report live progress: stages, page and archive counts, download bytes, rate-limit waits."""

import io
import json
import zipfile
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from gva.core.progress import ProgressReporter
from gva.core.run import EventBus, RunEvent
from gva.intel.feeds.kev import KevLoader
from gva.intel.feeds.nvd import NvdLoader
from gva.intel.feeds.osv import OsvLoader
from gva.intel.store import IntelStore

FIX = Path(__file__).parent.parent / "fixtures" / "intel"
NVD_URL = NvdLoader.source.url
OSV_URL = "https://osv.example/{ecosystem}/all.zip"


class Recorder:
    def __init__(self) -> None:
        self.events: list[RunEvent] = []

    def __call__(self, event: RunEvent) -> None:
        self.events.append(event)

    def stages(self) -> list[str]:
        return [e.message for e in self.events if e.kind == "stage"]

    def progress(self, task: str) -> list[dict[str, Any]]:
        return [e.data for e in self.events if e.kind == "progress" and e.data["task"] == task]


def attach(loader: Any) -> Recorder:
    """Give ``loader`` a live, unthrottled reporter and return what it publishes."""
    bus = EventBus()
    recorder = Recorder()
    bus.subscribe(recorder)
    loader.progress = ProgressReporter(bus, "run-1", min_interval=0)
    return recorder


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


def page(name: str) -> httpx.Response:
    return httpx.Response(200, content=(FIX / name).read_bytes())


@respx.mock
async def test_simple_feed_announces_download_parse_and_record_count(client, store) -> None:  # type: ignore[no-untyped-def]
    body = (FIX / "kev.json").read_bytes()
    respx.get(KevLoader.source.url).respond(200, content=body)
    loader = KevLoader(client)
    rec = attach(loader)
    await loader.update(store)
    stages = rec.stages()
    assert stages[0] == "kev: downloading from www.cisa.gov"
    assert stages[1].startswith("kev: parsing ") and stages[1].endswith(" B")
    assert stages[2] == "kev: parsed 2 records (2 skipped), storing"
    parsed = next(e for e in rec.events if e.message == stages[2])
    assert parsed.data == {"source": "kev", "records": 2, "skipped": 2}
    download = rec.progress("kev download")
    # One done event only, even though the download reached its declared size.
    assert [d["done"] for d in download].count(True) == 1
    assert download[-1]["current"] == len(body) and download[-1]["total"] == len(body)
    assert download[-1]["unit"] == "bytes"


@respx.mock
async def test_nvd_reports_page_progress_and_pacing(client, store) -> None:  # type: ignore[no-untyped-def]
    respx.get(NVD_URL).mock(side_effect=[page("nvd_page1.json"), page("nvd_page2.json")])
    loader = NvdLoader(client, api_key="", sleep=Sleeper())
    rec = attach(loader)
    await loader.update(store)
    stages = rec.stages()
    assert "nvd: full download (no previous snapshot)" in stages
    assert any("waiting 6s between pages" in s and "NVD_API_KEY" in s for s in stages)
    pages = rec.progress("nvd pages")
    assert [(p["current"], p["total"], p["done"]) for p in pages] == [(0, None, False), (1, 2, False), (2, 2, True)]
    assert pages[1]["item"] == "2 of 4 CVEs" and pages[1]["percent"] == 50.0
    assert pages[-1]["unit"] == "pages"
    finished = next(e for e in rec.events if e.kind == "progress" and e.data["task"] == "nvd pages" and e.data["done"])
    assert finished.message == "3 CVEs loaded"
    assert "nvd: 3 CVEs received, recording snapshot" in stages
    # Each page is its own download, with its byte count.
    assert sum(1 for d in rec.progress("nvd download") if d["done"]) == 2


@respx.mock
async def test_nvd_with_api_key_does_not_announce_pacing_or_leak_key(client, store) -> None:  # type: ignore[no-untyped-def]
    respx.get(NVD_URL).mock(side_effect=[page("nvd_page1.json"), page("nvd_page2.json")])
    loader = NvdLoader(client, api_key="s3cret-key", sleep=Sleeper())
    rec = attach(loader)
    await loader.update(store)
    assert not any("waiting" in s for s in rec.stages())
    assert all("s3cret-key" not in repr(e.model_dump()) for e in rec.events)


@respx.mock
async def test_nvd_rate_limit_wait_is_announced(client, store) -> None:  # type: ignore[no-untyped-def]
    first = json.loads((FIX / "nvd_page1.json").read_text())["vulnerabilities"][:1]
    one = {"totalResults": 1, "vulnerabilities": first}
    respx.get(NVD_URL).mock(side_effect=[httpx.Response(429), httpx.Response(200, json=one)])
    loader = NvdLoader(client, api_key="", sleep=Sleeper())
    rec = attach(loader)
    await loader.update(store)
    waiting = [e for e in rec.events if e.kind == "stage" and "rate limited" in e.message]
    assert [e.message for e in waiting] == ["nvd: rate limited by the server, retrying in 10s (retry 1 of 3)"]
    assert waiting[0].data == {"source": "nvd", "wait_seconds": 10.0, "retry": 1}


@respx.mock
async def test_nvd_failure_closes_page_task_as_stopped(client, store) -> None:  # type: ignore[no-untyped-def]
    respx.get(NVD_URL).mock(side_effect=[page("nvd_page1.json"), httpx.Response(200, content=b"{not json")])
    loader = NvdLoader(client, api_key="", sleep=Sleeper())
    rec = attach(loader)
    with pytest.raises(Exception, match="nvd"):
        await loader.update(store)
    finished = [e for e in rec.events if e.kind == "progress" and e.data["task"] == "nvd pages" and e.data["done"]]
    assert len(finished) == 1 and finished[0].message == "stopped"


@respx.mock
async def test_nvd_incremental_windows_are_announced(client, store) -> None:  # type: ignore[no-untyped-def]
    respx.get(NVD_URL).mock(side_effect=[page("nvd_page1.json"), page("nvd_page2.json")])
    await NvdLoader(client, api_key="", sleep=Sleeper()).update(store)
    from datetime import timedelta

    store.now = lambda: store.snapshot("nvd").fetched_at + timedelta(days=200)  # type: ignore[union-attr]
    empty = httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})
    respx.get(NVD_URL).mock(side_effect=[empty, empty])
    loader = NvdLoader(client, api_key="k", sleep=Sleeper())
    rec = attach(loader)
    await loader.update(store)
    stages = rec.stages()
    assert any(
        s.startswith("nvd: incremental update of CVEs changed since ") and "(2 date windows)" in s for s in stages
    )
    assert sum(1 for s in stages if s.startswith("nvd: date window ")) == 2
    pages = rec.progress("nvd pages")
    assert pages[-1]["done"] and pages[-1]["current"] == 2


def osv_zip(count: int) -> bytes:
    record = {
        "id": "PYSEC-2021-1",
        "aliases": [],
        "summary": "s",
        "modified": "m",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "Django"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1"}]}],
            }
        ],
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for i in range(count):
            zf.writestr(f"{i}.json", json.dumps({**record, "id": f"PYSEC-2021-{i}"}))
    return buf.getvalue()


@respx.mock
async def test_osv_reports_archives_and_advisories(client, store) -> None:  # type: ignore[no-untyped-def]
    respx.get("https://osv.example/PyPI/all.zip").respond(200, content=osv_zip(3))
    respx.get("https://osv.example/npm/all.zip").respond(200, content=osv_zip(2))
    loader = OsvLoader(client, url_override=OSV_URL, ecosystems=("PyPI", "npm"))
    rec = attach(loader)
    await loader.update(store)
    archives = rec.progress("osv archives")
    assert [(a["current"], a["total"], a["done"]) for a in archives] == [(0, 2, False), (1, 2, False), (2, 2, True)]
    assert archives[1]["item"] == "PyPI"
    advisories = rec.progress("osv PyPI advisories")
    assert advisories[-1] == {**advisories[-1], "current": 3, "total": 3, "done": True, "unit": "records"}
    assert sum(1 for a in advisories if a["done"]) == 1
    stages = rec.stages()
    assert "osv: downloading PyPI archive (1/2)" in stages and "osv: downloading npm archive (2/2)" in stages
    assert any(s.startswith("osv: reading 3 PyPI advisories from ") for s in stages)
    assert "osv: parsed 5 records (0 skipped), storing" in stages


@respx.mock
async def test_osv_bad_archive_closes_tasks_as_stopped(client, store) -> None:  # type: ignore[no-untyped-def]
    respx.get("https://osv.example/PyPI/all.zip").respond(200, content=b"nope")
    loader = OsvLoader(client, url_override=OSV_URL, ecosystems=("PyPI",))
    rec = attach(loader)
    with pytest.raises(Exception, match="osv"):
        await loader.update(store)
    finished = [e for e in rec.events if e.kind == "progress" and e.data["task"] == "osv archives" and e.data["done"]]
    assert len(finished) == 1 and finished[0].message == "stopped"


@respx.mock
async def test_compressed_feed_announces_decompressing(client, store) -> None:  # type: ignore[no-untyped-def]
    import gzip

    from gva.intel.feeds.epss import EpssLoader

    respx.get(EpssLoader.source.url).respond(200, content=gzip.compress((FIX / "epss.csv").read_bytes()))
    loader = EpssLoader(client)
    rec = attach(loader)
    await loader.update(store)
    stages = rec.stages()
    decompress = [s for s in stages if s.startswith("epss: decompressing ")]
    assert len(decompress) == 1
    assert stages.index(decompress[0]) < next(i for i, s in enumerate(stages) if s.startswith("epss: parsing "))
