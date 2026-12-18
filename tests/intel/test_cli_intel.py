"""``gva intel update`` and ``gva intel status``."""

import gzip
import json
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from gva.interfaces.cli import intel as intel_cli
from gva.intel.feeds import FEED_CLASSES
from gva.intel.updater import IntelUpdater
from gva.settings import Settings

FIX = Path(__file__).parent.parent / "fixtures" / "intel"
runner = CliRunner()


@pytest.fixture(autouse=True)
def updater(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> IntelUpdater:
    inst = IntelUpdater(Settings(data_dir=tmp_path / "data"))
    monkeypatch.setattr(intel_cli, "build_updater", lambda: inst)
    return inst


def mock_feeds(kev_status: int = 200) -> None:
    respx.get(FEED_CLASSES["kev"].source.url).respond(kev_status, content=(FIX / "kev.json").read_bytes())
    respx.get(FEED_CLASSES["epss"].source.url).respond(200, content=gzip.compress((FIX / "epss.csv").read_bytes()))


@respx.mock
def test_cli_update_exit_codes() -> None:
    mock_feeds()
    ok = runner.invoke(intel_cli.app, ["update", "-s", "kev", "-s", "epss"])
    assert ok.exit_code == 0 and "kev: ok" in ok.output
    respx.clear()
    mock_feeds(kev_status=500)
    failed = runner.invoke(intel_cli.app, ["update", "-s", "kev", "-s", "epss"])
    assert failed.exit_code == 3 and "kev: FAILED" in failed.output and "epss: ok" in failed.output
    bad = runner.invoke(intel_cli.app, ["update", "-s", "nope"])
    assert bad.exit_code == 2


def test_cli_url_override_must_be_https_and_well_formed() -> None:
    assert runner.invoke(intel_cli.app, ["update", "-s", "kev", "--url", "kev=http://x.example/a"]).exit_code == 2
    assert runner.invoke(intel_cli.app, ["update", "--url", "novalue"]).exit_code == 2


@respx.mock
def test_cli_status_json_shape() -> None:
    mock_feeds()
    runner.invoke(intel_cli.app, ["update", "-s", "kev"])
    result = runner.invoke(intel_cli.app, ["status", "--json"])
    rows = {r["source"]: r for r in json.loads(result.output)}
    assert result.exit_code == 0
    assert rows["kev"]["missing"] is False and rows["kev"]["records"] == 2
    assert rows["nvd"]["missing"] is True


def test_cli_status_with_no_db_shows_all_missing_and_creates_nothing(updater: IntelUpdater) -> None:
    result = runner.invoke(intel_cli.app, ["status"])
    assert result.exit_code == 0 and result.output.count("MISSING") == len(FEED_CLASSES)
    assert not updater.settings.data_dir.exists()


def test_cli_status_flags_stale(updater: IntelUpdater) -> None:
    from datetime import UTC, datetime, timedelta

    from gva.intel.store import IntelStore, Snapshot

    store = IntelStore.open(updater.db_path)
    when = datetime.now(UTC) - timedelta(days=30)
    old = Snapshot(source="kev", fetched_at=when, sha256="x", records=3, url="https://x")
    with store.transaction():
        store.record_snapshot("kev", old)
    store.close()
    assert "STALE" in runner.invoke(intel_cli.app, ["status"]).output


@respx.mock
def test_cli_markup_in_error_text_printed_literally() -> None:
    respx.get(FEED_CLASSES["kev"].source.url).mock(side_effect=httpx.ConnectError("[bold red]boom[/]"))
    result = runner.invoke(intel_cli.app, ["update", "-s", "kev"])
    assert result.exit_code == 3 and "[bold red]" not in result.output and "FAILED" in result.output
