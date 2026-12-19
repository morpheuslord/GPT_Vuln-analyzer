"""The rule engine: order, no-data rules, failing queries, the time budget, severity and credit."""

from __future__ import annotations

import itertools
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from gva.core.evidence import Severity
from gva.ingest.detectors import DetectorHit
from gva.rules.engine import RuleEngine, RuleSourceStats
from tests.rules.compiler_fakes import cloud, web
from tests.rules.engine_fakes import build, engine_for, log_for, make_store, rule, settings, write_rules

WEB = [web(i, i, "203.0.113.5", 404, f"/a{i}") for i in range(5)] + [web(50, 60, "198.51.100.7", 200, "/ok")]


def run_rules(tmp_path: Path, rules: list[dict[str, Any]], records: list[Any] = WEB, **engine: Any) -> RuleEngine:
    """Build a catalogue of just ``rules`` (bundled pack off) and run it; hits are on ``.found``."""
    folder = write_rules(tmp_path / "mine", *rules)
    catalogue = build(tmp_path, folders=[folder])
    catalogue.entries = [e for e in catalogue.entries if e.origin == "local"]
    runner = engine_for(catalogue, log_for(tmp_path), **engine)
    with make_store(tmp_path, list(records)) as store:
        runner.found = runner.run(store)  # type: ignore[attr-defined]
    return runner


def found(runner: RuleEngine) -> list[DetectorHit]:
    return runner.found  # type: ignore[attr-defined, no-any-return]


# -- hits ------------------------------------------------------------------------------------


def test_event_rule_hits_group_by_subject_with_credit(tmp_path: Path) -> None:
    runner = run_rules(tmp_path, [rule("scan")])
    (hit,) = found(runner)
    assert (hit.rule_id, hit.rule_source, hit.severity, hit.total_records) == (
        "local:scan",
        "local",
        Severity.MEDIUM,
        5,
    )
    assert hit.rule_author == "Ann Author" and hit.rule_pack == "Local rules" and hit.rule_format == "native"
    assert hit.attribution().startswith("Rule: rule scan by Ann Author, Local rules (")
    assert len(hit.record_ids) == 5 and hit.exact


def test_rules_that_match_nothing_make_no_hits(tmp_path: Path) -> None:
    runner = run_rules(tmp_path, [rule("none", detection={"s": {"code": 999}, "condition": "s"})])
    assert found(runner) == [] and runner.stats["local"].run == 1 and runner.stats["local"].hits == 0


def test_escalation_raises_the_severity(tmp_path: Path) -> None:
    detection = {"s": {"code": 404}, "worse": {"path|startswith": "/a3"}, "condition": "s"}
    runner = run_rules(
        tmp_path, [rule("esc", detection=detection, escalations=[{"selection": "worse", "level": "critical"}])]
    )
    assert [h.severity for h in found(runner)] == [Severity.CRITICAL]


def test_correlation_severity_is_the_band_raised_by_escalation(tmp_path: Path) -> None:
    corr = {"type": "event_count", "group_by": ["src"], "timespan_s": 300, "bands": {"low": 2, "high": 5}}
    runner = run_rules(tmp_path, [rule("burst", level="info", correlation=corr)])
    (hit,) = found(runner)
    assert (
        hit.severity is Severity.HIGH
        and hit.subject == "203.0.113.5"
        and "5 matches inside 300 seconds" in hit.description
    )
    below = {**corr, "bands": {"medium": 9}}
    assert found(run_rules(tmp_path / "again", [rule("quiet", correlation=below)])) == []


def test_gva_pack_rules_carry_no_credit_but_keep_old_source_names(tmp_path: Path) -> None:
    catalogue = build(tmp_path)
    runner = engine_for(catalogue, log_for(tmp_path))
    flows = [web(i, i, "203.0.113.5", 404) for i in range(60)]
    with make_store(tmp_path, flows) as store:
        hits = runner.run(store)
    scan = next(h for h in hits if h.rule_id == "GVA-ING-030")
    assert scan.rule_source == "gva" and scan.rule_pack == "" and scan.attribution() == ""
    assert scan.severity is Severity.MEDIUM and scan.subject == "203.0.113.5"


# -- order, no data, failures, budget --------------------------------------------------------


def test_rules_run_high_level_first_then_by_id(tmp_path: Path) -> None:
    rules = [rule("b", level="low"), rule("c", level="high"), rule("a", level="high"), rule("d", level="critical")]
    runner = run_rules(tmp_path, rules)
    assert [h.rule_id for h in found(runner)] == ["local:d", "local:a", "local:c", "local:b"]


def test_rules_for_formats_not_in_the_store_are_counted_not_queried(tmp_path: Path) -> None:
    cloudtrail_rule = rule(
        "ct", logsource={"product": "aws", "service": "cloudtrail"}, fieldmap=None,
        detection={"s": {"eventName": "DeleteTrail"}, "condition": "s"},
    )  # fmt: skip
    runner = run_rules(tmp_path, [rule("scan"), cloudtrail_rule])
    stats = runner.stats["local"]
    assert (stats.loaded, stats.applicable, stats.run, stats.no_data, stats.hits) == (2, 1, 1, 1, 1)
    # With CloudTrail records in the store the same rule is applicable and fires.
    again = run_rules(tmp_path / "ct", [cloudtrail_rule], [cloud(1, 0)])
    assert again.stats["local"].no_data == 0 and [h.rule_id for h in found(again)] == ["local:ct"]


def test_an_empty_store_runs_nothing(tmp_path: Path) -> None:
    runner = run_rules(tmp_path, [rule("scan")], records=[])
    assert found(runner) == [] and runner.stats["local"].run == 0 and runner.stats["local"].no_data == 1


def test_one_failing_query_is_recorded_and_the_rest_run(tmp_path: Path) -> None:
    folder = write_rules(tmp_path / "mine", rule("bad", level="critical"), rule("good"))
    catalogue = build(tmp_path, folders=[folder])
    catalogue.entries = [e for e in catalogue.entries if e.origin == "local"]
    broken = next(e for e in catalogue.entries if e.spec.id == "local:bad")
    assert broken.compiled is not None
    broken.compiled = broken.compiled.model_copy(update={"sql": "SELECT * FROM table_that_is_not_there"})
    runner = engine_for(catalogue, log_for(tmp_path))
    with make_store(tmp_path, WEB) as store:
        hits = runner.run(store)
    assert [h.rule_id for h in hits] == ["local:good"]
    assert runner.stats["local"].failed == 1 and runner.stats["local"].run == 1
    assert any("local:bad failed" in w for w in runner.warnings)
    assert any("local:bad" in e["message"] for e in log_for(tmp_path).tail(50, kind="run", level="warning"))


def test_budget_stop_is_a_warning_not_a_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ticks = itertools.chain([0.0, 0.0, 0.0, 0.0], itertools.repeat(100.0))
    monkeypatch.setattr("gva.rules.engine.time", SimpleNamespace(monotonic=lambda: next(ticks)))
    runner = run_rules(tmp_path, [rule("first", level="high"), rule("second")], time_budget_s=1)
    assert [h.rule_id for h in found(runner)] == ["local:first"]
    assert runner.stats["local"].budget_cut == 1 and any("time budget" in w for w in runner.warnings)
    assert any("time budget" in e["message"] for e in log_for(tmp_path).tail(50, kind="run", level="warning"))


def test_no_budget_means_every_rule_runs(tmp_path: Path) -> None:
    runner = run_rules(tmp_path, [rule(f"r{i}") for i in range(5)], time_budget_s=0)
    assert runner.stats["local"].run == 5 and runner.stats["local"].budget_cut == 0


def test_max_rows_caps_what_a_rule_reads(tmp_path: Path) -> None:
    runner = run_rules(tmp_path, [rule("scan")], max_rows=2)
    assert found(runner)[0].total_records == 2


def test_a_noisy_scanner_cannot_hide_a_second_attacker_and_the_cap_is_logged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("gva.rules.compiler.RuleCompiler.DEFAULT_EVENT_ROWS", 50)
    noisy = [web(i, i * 0.1, "198.51.100.200", 404, f"/a{i}") for i in range(200)]
    quiet = [web(1_000 + i, 5_000 + i, "203.0.113.45", 404, "/etc/passwd") for i in range(3)]
    began = time.monotonic()
    runner = run_rules(tmp_path, [rule("scan")], records=noisy + quiet)
    assert time.monotonic() - began < 15
    by_subject = {hit.subject: hit for hit in found(runner)}
    assert set(by_subject) == {"198.51.100.200", "203.0.113.45"}
    assert by_subject["203.0.113.45"].total_records == 3
    assert runner.stats["local"].capped == 1 and "row cap" in runner.stats["local"].note()
    warned = [e for e in log_for(tmp_path).tail(100, kind="run") if e.get("level") == "warning" and e.get("cap")]
    assert warned and warned[0]["cap"] == 50 and warned[0]["rule"].endswith("scan")


def test_a_rule_under_its_cap_is_not_reported_as_capped(tmp_path: Path) -> None:
    runner = run_rules(tmp_path, [rule("scan")])
    assert runner.stats["local"].capped == 0 and "row cap" not in runner.stats["local"].note()


def test_the_run_is_written_to_the_rules_log(tmp_path: Path) -> None:
    run_rules(tmp_path, [rule("scan")])
    summary = [e for e in log_for(tmp_path).tail(100, kind="run") if e.get("source") == "local"]
    assert summary and summary[-1]["applicable"] == 1 and summary[-1]["hits"] == 1


# -- stats -----------------------------------------------------------------------------------


def test_source_stats_describe_age_and_counts() -> None:
    from datetime import UTC, datetime, timedelta

    now = datetime(2026, 12, 19, tzinfo=UTC)
    stats = RuleSourceStats(
        source_id="sigmahq", loaded=10, applicable=4, run=4, no_data=6, failed=1,
        fetched_at=now - timedelta(days=3), commit="abcdef0123456789",
    )  # fmt: skip
    assert stats.age_text(now) == "downloaded 3 days ago (commit abcdef01)"
    assert stats.note().startswith("10 rules loaded, 4 applicable, 4 run, 6 without data, 1 failed;")
    assert RuleSourceStats(source_id="gva").age_text() == "bundled with GVA"
    assert RuleSourceStats(source_id="local").age_text() == "your own rule folders"
    assert "today" in RuleSourceStats(source_id="x", fetched_at=now).age_text(now)


def test_settings_helper_builds_rules_settings() -> None:
    assert settings(min_level="high").rules.min_level == "high"


def test_a_lazy_catalogue_compiles_only_rules_whose_log_source_has_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cloudtrail_rule = rule(
        "ct", logsource={"product": "aws", "service": "cloudtrail"}, fieldmap=None,
        detection={"s": {"eventName": "DeleteTrail"}, "condition": "s"},
    )  # fmt: skip
    folder = write_rules(tmp_path / "mine", rule("scan"), cloudtrail_rule)
    catalogue = build(tmp_path, folders=[folder], lazy=True)
    catalogue.entries = [e for e in catalogue.entries if e.origin == "local"]
    compiled: list[str] = []
    real = catalogue.compiler.compile
    monkeypatch.setattr(catalogue.compiler, "compile", lambda spec: compiled.append(spec.id) or real(spec))
    runner = engine_for(catalogue, log_for(tmp_path))
    with make_store(tmp_path, list(WEB)) as store:
        hits = runner.run(store)
    stats = runner.stats["local"]
    assert compiled == ["local:scan"] and [h.rule_id for h in hits] == ["local:scan"]
    assert (stats.loaded, stats.applicable, stats.run, stats.no_data) == (2, 1, 1, 1)
    assert any("rules can run" in e["message"] for e in log_for(tmp_path).tail(50, kind="load"))


def test_a_lazy_rule_that_cannot_compile_is_skipped_and_logged_when_it_has_data(tmp_path: Path) -> None:
    broken = rule("broken", detection={"s": {"nosuchfield": 1}, "condition": "s"})
    folder = write_rules(tmp_path / "mine", broken)
    catalogue = build(tmp_path, folders=[folder], lazy=True)
    catalogue.entries = [e for e in catalogue.entries if e.origin == "local"]
    runner = engine_for(catalogue, log_for(tmp_path))
    with make_store(tmp_path, list(WEB)) as store:
        assert runner.run(store) == []
    assert runner.stats["local"].run == 0 and any("cannot run" in e.reason for e in catalogue.entries)
    assert any(s.rule_id == "local:broken" for s in catalogue.skipped)
