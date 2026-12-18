"""IntelUpdater: per-source isolation, validation and status."""

import gzip
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import respx

from gva.errors import ConfigError
from gva.intel.feeds import FEED_CLASSES
from gva.intel.store import IntelStore, Snapshot
from gva.intel.updater import IntelUpdater
from gva.settings import Settings

FIX = Path(__file__).parent.parent / "fixtures" / "intel"
KEV_URL = FEED_CLASSES["kev"].source.url
EPSS_URL = FEED_CLASSES["epss"].source.url


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(data_dir=tmp_path / "data", intel_max_age_days=7)


@pytest.fixture
async def client():
    async with httpx.AsyncClient() as c:
        yield c


@respx.mock
async def test_update_selected_sources_with_fixtures(settings, client) -> None:  # type: ignore[no-untyped-def]
    respx.get(KEV_URL).respond(200, content=(FIX / "kev.json").read_bytes())
    respx.get(EPSS_URL).respond(200, content=gzip.compress((FIX / "epss.csv").read_bytes()))
    report = await IntelUpdater(settings, client).update(["kev", "epss"])
    assert report.all_ok and set(report.results) == {"kev", "epss"}
    assert report.results["kev"].snapshot is not None and report.results["kev"].snapshot.records == 2


@respx.mock
async def test_one_failing_source_does_not_block_others(settings, client) -> None:  # type: ignore[no-untyped-def]
    respx.get(KEV_URL).respond(500)
    respx.get(EPSS_URL).respond(200, content=gzip.compress((FIX / "epss.csv").read_bytes()))
    report = await IntelUpdater(settings, client).update(["kev", "epss"])
    assert not report.all_ok
    assert not report.results["kev"].ok and "500" in (report.results["kev"].error or "")
    assert report.results["epss"].ok


async def test_unknown_source_is_config_error(settings, client) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(ConfigError, match="nope"):
        await IntelUpdater(settings, client).update(["nope"])
    with pytest.raises(ConfigError):
        await IntelUpdater(settings, client).update(["kev"], {"bogus": "https://x.example/"})


async def test_override_must_be_https(settings, client) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(ConfigError, match="https"):
        await IntelUpdater(settings, client).update(["kev"], {"kev": "http://x.example/kev.json"})
    with pytest.raises(ConfigError):
        await IntelUpdater(settings, client).update(["kev"], {"kev": "file:///etc/passwd"})


@respx.mock
async def test_override_url_is_used(settings, client) -> None:  # type: ignore[no-untyped-def]
    body = {"vulnerabilities": [{"cveID": "CVE-2020-0001", "dateAdded": "d"}]}
    respx.get("https://mirror.example/kev.json").respond(200, content=json.dumps(body).encode())
    report = await IntelUpdater(settings, client).update(["kev"], {"kev": "https://mirror.example/kev.json"})
    assert report.all_ok


def test_status_with_no_db_is_all_missing_and_creates_nothing(settings) -> None:  # type: ignore[no-untyped-def]
    rows = IntelUpdater(settings).status()
    assert {r.source for r in rows} == set(FEED_CLASSES) and all(r.missing for r in rows)
    assert not settings.data_dir.exists()


def test_status_marks_stale_and_missing(settings) -> None:  # type: ignore[no-untyped-def]
    now = datetime(2026, 12, 16, tzinfo=UTC)
    store = IntelStore.open(settings.data_dir / "intel.db")
    for name, age in (("kev", 1), ("epss", 30)):
        snap = Snapshot(source=name, fetched_at=now - timedelta(days=age), sha256="x", records=5, url="https://x")
        with store.transaction():
            store.record_snapshot(name, snap)
    store.close()
    rows = {r.source: r for r in IntelUpdater(settings, now=lambda: now).status()}
    assert not rows["kev"].stale and rows["kev"].age_days == pytest.approx(1)
    assert rows["epss"].stale
    assert rows["nvd"].missing and not rows["nvd"].stale


@respx.mock
async def test_update_publishes_progress_events(settings, client) -> None:  # type: ignore[no-untyped-def]
    from gva.core.run import EventBus, RunEvent

    respx.get(KEV_URL).respond(200, content=(FIX / "kev.json").read_bytes())
    respx.get(EPSS_URL).respond(500)
    bus = EventBus()
    events: list[RunEvent] = []
    bus.subscribe(events.append)
    report = await IntelUpdater(settings, client).update(["kev", "epss"], events=bus, run_id="intel-test")
    assert not report.all_ok
    assert all(e.run_id == "intel-test" for e in events)
    assert events[0].kind == "run_started" and events[0].message == "intel update"
    assert events[-1].kind == "run_finished" and events[-1].data == {"exit_code": 3}
    sources = [e.data for e in events if e.kind == "progress" and e.data["task"] == "sources"]
    assert (sources[0]["current"], sources[0]["total"], sources[0]["done"]) == (0, 2, False)
    assert sources[-1]["done"] and sources[-1]["current"] == 2 and sources[-1]["unit"] == "sources"
    assert sum(1 for s in sources if s["done"]) == 1
    stages = [e.message for e in events if e.kind == "stage"]
    assert stages[:2] == ["kev: updating (1/2)", "kev: downloading from www.cisa.gov"]
    assert "kev: stored 2 records" in stages and "epss: updating (2/2)" in stages
    kev_stages = [e for e in events if e.kind == "stage" and e.data.get("source") == "kev"]
    assert len(kev_stages) >= 4
    warnings = [e for e in events if e.kind == "warning"]
    assert len(warnings) == 1 and warnings[0].message.startswith("epss: failed (") and "500" in warnings[0].message
    assert warnings[0].data == {"source": "epss"}
    downloads = [e.data for e in events if e.kind == "progress" and e.data["task"] == "kev download"]
    assert downloads and downloads[-1]["done"]


@respx.mock
async def test_update_all_ok_finishes_with_exit_code_zero(settings, client) -> None:  # type: ignore[no-untyped-def]
    from gva.core.run import EventBus, RunEvent

    respx.get(KEV_URL).respond(200, content=(FIX / "kev.json").read_bytes())
    bus = EventBus()
    events: list[RunEvent] = []
    bus.subscribe(events.append)
    await IntelUpdater(settings, client).update(["kev"], events=bus)
    assert events[-1].kind == "run_finished" and events[-1].data == {"exit_code": 0}
    assert events[0].run_id.startswith("intel-") and not any(e.kind == "warning" for e in events)
