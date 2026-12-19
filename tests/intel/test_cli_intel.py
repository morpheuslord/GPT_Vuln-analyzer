"""``gva intel update`` and ``gva intel status``."""

import gzip
import json
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from gva.intel.feeds import FEED_CLASSES
from gva.intel.updater import IntelUpdater
from gva.interfaces.cli import intel as intel_cli
from gva.rules.sources import SourceIndex
from gva.settings import Settings
from tests.rules.sources_fakes import (
    COMMIT_A,
    ENTRY_DATA,
    FakeGitHub,
    archive_url,
    good_archive,
    install_stand_in_loader,
)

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


@respx.mock
def test_cli_update_prints_progress_to_stderr_in_plain_mode() -> None:
    mock_feeds(kev_status=500)
    result = runner.invoke(intel_cli.app, ["update", "-s", "kev", "-s", "epss", "--progress", "plain"])
    assert result.exit_code == 3
    err = result.stderr
    for expected in (
        "started intel update",
        "kev: updating (1/2)",
        "warning: kev: failed (",
        "epss: updating (2/2)",
        "epss: downloading from epss.cyentia.com",
        "epss download: done,",
        "epss: decompressing ",
        "epss: parsing ",
        "epss: parsed ",
        "epss: stored ",
        "sources: done, 2 sources",
        "finished intel update in ",
    ):
        assert expected in err, expected
    assert err.index("kev: updating") < err.index("epss: updating") < err.index("finished intel update")
    assert err.count("sources: done") == 1 and err.count("epss download: done") == 1
    # Plain mode: no colour codes or cursor movement on stderr.
    assert "\x1b[" not in err
    # stdout keeps only the per-source summary, exactly as before.
    lines = result.stdout.splitlines()
    assert len(lines) == 1 and lines[0].startswith("epss: ok, ") and lines[0].endswith(" records")
    assert "kev: FAILED" in err and "kev: FAILED" not in result.stdout
    assert "updating" not in result.stdout


@respx.mock
def test_cli_update_progress_off_and_quiet_show_no_progress() -> None:
    mock_feeds()
    off = runner.invoke(intel_cli.app, ["update", "-s", "kev", "--progress", "off"])
    assert off.exit_code == 0 and "updating" not in off.stderr and "kev: ok, 2 records" in off.stdout
    quiet = runner.invoke(intel_cli.app, ["update", "-s", "kev", "--quiet"])
    assert quiet.exit_code == 0 and quiet.stderr == ""


@respx.mock
def test_cli_update_no_color_and_verbose_progress() -> None:
    mock_feeds()
    result = runner.invoke(intel_cli.app, ["update", "-s", "kev", "--progress", "plain", "-v", "--no-color"])
    assert result.exit_code == 0 and "\x1b[" not in result.stderr
    assert "kev: parsed 2 records" in result.stderr and "kev download:" in result.stderr
    assert result.stdout.strip() == "kev: ok, 2 records"


# ---- rule sources inside intel ------------------------------------------------------------


@pytest.fixture
def rules_updater(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[IntelUpdater, FakeGitHub]:
    """An updater whose rule sources come from a canned GitHub; only the demo source is on."""
    install_stand_in_loader(monkeypatch)
    settings = Settings(data_dir=tmp_path / "rules-data")
    settings.rules.sources = [ENTRY_DATA]
    settings.rules.disabled_sources = [entry.id for entry in SourceIndex.bundled().sources]
    github = FakeGitHub()
    github.add(archive_url(COMMIT_A), httpx.Response(200, content=good_archive()))
    inst = IntelUpdater(settings, client=github.client())
    monkeypatch.setattr(intel_cli, "build_updater", lambda: inst)
    return inst, github


def test_update_rules_runs_the_rules_updater(rules_updater: tuple[IntelUpdater, FakeGitHub]) -> None:
    _, github = rules_updater
    out = runner.invoke(intel_cli.app, ["update", "-s", "rules"])
    assert out.exit_code == 0 and "rules: ok, 1 of 1 sources, 2 rules" in out.output
    assert archive_url(COMMIT_A) in github.urls


def test_status_lists_installed_rule_sources(rules_updater: tuple[IntelUpdater, FakeGitHub]) -> None:
    runner.invoke(intel_cli.app, ["update", "-s", "rules"])
    rows = {r["source"]: r for r in json.loads(runner.invoke(intel_cli.app, ["status", "--json"]).output)}
    assert rows["rules:demo"]["missing"] is False and rows["rules:demo"]["records"] == 2
    assert "rules:demo" in runner.invoke(intel_cli.app, ["status"]).output


def test_status_without_rules_has_no_rule_rows(updater: IntelUpdater) -> None:
    rows = json.loads(runner.invoke(intel_cli.app, ["status", "--json"]).output)
    assert not [r for r in rows if r["source"].startswith("rules")]


def test_rules_are_not_fetched_unless_named(rules_updater: tuple[IntelUpdater, FakeGitHub]) -> None:
    inst, github = rules_updater
    names = inst._validate(None, {})
    assert "rules" not in names and github.requests == []


def test_rules_has_no_url_override(rules_updater: tuple[IntelUpdater, FakeGitHub]) -> None:
    out = runner.invoke(intel_cli.app, ["update", "-s", "rules", "--url", "rules=https://x.example/y"])
    assert out.exit_code == 2 and "sources_url" in out.output


def test_rules_failure_exits_3_and_names_the_source(rules_updater: tuple[IntelUpdater, FakeGitHub]) -> None:
    _, github = rules_updater
    github.routes.clear()
    out = runner.invoke(intel_cli.app, ["update", "-s", "rules"])
    assert out.exit_code == 3 and "rules: FAILED" in out.output and "demo" in out.output


def test_unknown_source_error_lists_rules(updater: IntelUpdater) -> None:
    out = runner.invoke(intel_cli.app, ["update", "-s", "nope"])
    assert out.exit_code == 2 and "rules" in out.output
