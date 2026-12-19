"""The rule catalogue: precedence, settings compatibility, switching rules off, installed sources and describe()."""

from __future__ import annotations

from pathlib import Path

import pytest

from gva.errors import ConfigError
from gva.rules.audit import RulesLog
from gva.rules.catalogue import CatalogueEntry, RuleCatalogue
from gva.rules.compiler import RuleCompiler
from gva.rules.loaders.base import LoaderRegistry
from gva.rules.model import LogSource
from gva.rules.sources import RuleSpecCache, SourceManager
from tests.rules.compiler_fakes import spec as make_spec
from tests.rules.engine_fakes import build, install_source, log_for, rule, settings, source_settings, write_rules

SIGMA_RULE = (
    "title: Sigma web rule\nid: 11111111-1111-1111-1111-111111111111\nauthor: Sig Ma\nlevel: high\n"
    "logsource:\n    category: webserver\ndetection:\n    s:\n        sc-status: 404\n    condition: s\n"
)


def entry(catalogue: RuleCatalogue, rule_id: str) -> CatalogueEntry:
    found = catalogue.get(rule_id)
    assert found is not None, rule_id
    return found


# -- the bundled pack ------------------------------------------------------------------------


def test_bundled_pack_loads_and_answers_to_both_ids(tmp_path: Path) -> None:
    catalogue = build(tmp_path)
    native = [e for e in catalogue.entries if e.spec.family is not None]
    assert len(native) == 17 and all(e.origin == "bundled" and e.compiled for e in native)
    assert entry(catalogue, "GVA-ING-021") is entry(catalogue, "gva:GVA-ING-021")
    assert catalogue.get("nope") is None and catalogue.get("") is None
    assert catalogue.source_stats["gva"].loaded >= 34


def test_rules_switched_off_in_settings_read_nothing(tmp_path: Path) -> None:
    catalogue = build(tmp_path, settings(enabled=False))
    assert catalogue.entries == [] and catalogue.source_stats == {}
    assert any("switched off" in e["message"] for e in log_for(tmp_path).tail(20, kind="load"))


def test_a_missing_rule_folder_is_a_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="does not exist"):
        build(tmp_path, folders=[tmp_path / "missing"])
    with pytest.raises(ConfigError, match="does not exist"):
        build(tmp_path, settings(rule_dirs=[tmp_path / "missing"]))


# -- precedence ------------------------------------------------------------------------------


def test_precedence_local_replaces_beats_bundled(tmp_path: Path) -> None:
    folder = write_rules(tmp_path / "mine", rule("mine", replaces="GVA-ING-034", level="high"))
    catalogue = build(tmp_path, folders=[folder])
    winner = entry(catalogue, "local:mine")
    assert winner.origin == "local" and winner.replaced == ["GVA-ING-034"]
    assert winner.file.endswith("mine.json")
    assert catalogue.get("GVA-ING-034") is None
    events = log_for(tmp_path).tail(100, kind="replace")
    assert any("GVA-ING-034" in e["message"] for e in events)


def test_precedence_local_replaces_beats_source(tmp_path: Path) -> None:
    config = source_settings()
    install_source(config, {"rules/web/a.yml": SIGMA_RULE})
    folder = write_rules(tmp_path / "mine", rule("fix", replaces="demo:11111111-1111-1111-1111-111111111111"))
    catalogue = build(tmp_path, config, [folder])
    assert catalogue.get("demo:11111111-1111-1111-1111-111111111111") is None
    assert entry(catalogue, "local:fix").replaced == ["demo:11111111-1111-1111-1111-111111111111"]


def test_precedence_source_rule_is_kept_without_a_replacement(tmp_path: Path) -> None:
    config = source_settings()
    install_source(config, {"rules/web/a.yml": SIGMA_RULE})
    found = entry(build(tmp_path, config), "demo:11111111-1111-1111-1111-111111111111")
    assert found.origin == "source" and found.file.startswith("demo:") and found.replaced == []


def test_precedence_same_id_in_two_local_folders_keeps_the_first(tmp_path: Path) -> None:
    first = write_rules(tmp_path / "one", rule("dup", title="first"))
    second = write_rules(tmp_path / "two", rule("dup", title="second"))
    catalogue = build(tmp_path, folders=[first, second])
    assert entry(catalogue, "local:dup").spec.title == "first"
    assert any("duplicate" in skip.reason for skip in catalogue.skipped)


def test_duplicate_ids_in_two_very_deep_paths_never_crash_the_build(tmp_path: Path) -> None:
    deep = Path(*["d" * 200] * 8)
    first = write_rules(tmp_path / "one" / deep, rule("dup", title="first"))
    second = write_rules(tmp_path / "two" / deep, rule("dup", title="second\x1b[0m"))
    catalogue = build(tmp_path, folders=[first, second])
    assert entry(catalogue, "local:dup").spec.title == "first"
    (skip,) = [s for s in catalogue.skipped if "duplicate" in s.reason]
    assert len(skip.reason) == 500 and len(skip.where) <= 300 and skip.rule_id == "local:dup"


def test_a_rule_that_fails_to_compile_with_a_huge_reason_is_listed_not_raised(tmp_path: Path) -> None:
    folder = write_rules(tmp_path / "mine", rule("big", title="t" * 5000, description="\x00" * 9000))
    catalogue = build(tmp_path, folders=[folder])
    assert all(len(s.reason) <= 500 and len(s.where) <= 300 for s in catalogue.skipped)


def test_precedence_replacing_a_rule_that_is_not_loaded_only_warns(tmp_path: Path) -> None:
    folder = write_rules(tmp_path / "mine", rule("lonely", replaces="sigmahq:not-installed"))
    catalogue = build(tmp_path, folders=[folder])
    assert entry(catalogue, "local:lonely").replaced == []
    assert any(e["level"] == "warning" for e in log_for(tmp_path).tail(100, kind="replace"))


# -- settings compatibility ------------------------------------------------------------------


def test_triage_settings_compat_rule_options(tmp_path: Path) -> None:
    config = settings(triage={"rules": {"GVA-ING-021": {"medium": 30, "window_s": 600}}})
    corr = entry(build(tmp_path, config), "GVA-ING-021").spec.correlation
    assert corr is not None and corr.bands == {"medium": 30, "high": 100} and corr.timespan_s == 600


def test_triage_settings_compat_severity_option_replaces_all_bands(tmp_path: Path) -> None:
    config = settings(triage={"rules": {"GVA-ING-020": {"severity": "low"}}})
    corr = entry(build(tmp_path, config), "GVA-ING-020").spec.correlation
    assert corr is not None and corr.bands == {"low": 50}


def test_triage_settings_compat_disabled_rules_and_sigma(tmp_path: Path) -> None:
    config = settings(triage={"disabled_rules": ["GVA-ING-024", "sigma"]})
    catalogue = build(tmp_path, config)
    assert not entry(catalogue, "GVA-ING-024").enabled
    sigma = [e for e in catalogue.entries if e.spec.family is None and e.spec.provenance.source_id == "gva"]
    assert sigma and all(not e.enabled and e.compiled is None for e in sigma)
    assert entry(catalogue, "GVA-ING-021").enabled


def test_triage_settings_compat_triage_enabled_false_switches_off_the_17_rules(tmp_path: Path) -> None:
    catalogue = build(tmp_path, settings(triage={"enabled": False}))
    native = [e for e in catalogue.entries if e.spec.family is not None]
    assert len(native) == 17 and not any(e.enabled for e in native)
    assert any(e.enabled for e in catalogue.entries if e.spec.family is None)


def test_triage_settings_compat_run_options_beat_settings(tmp_path: Path) -> None:
    config = settings(triage={"rules": {"GVA-ING-021": {"medium": 30}}})
    catalogue = build(tmp_path, config, overrides={"GVA-ING-021": {"medium": 40}}, disabled=["gva:GVA-ING-034"])
    corr = entry(catalogue, "GVA-ING-021").spec.correlation
    assert corr is not None and corr.bands["medium"] == 40
    assert not entry(catalogue, "GVA-ING-034").enabled


def test_triage_settings_compat_bad_options_are_config_errors(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        build(tmp_path, overrides={"GVA-ING-021": {"nope": 1}})
    with pytest.raises(ConfigError):
        build(tmp_path, disabled=["GVA-ING-999"])
    with pytest.raises(ConfigError, match="no bands"):
        build(tmp_path, overrides={"GVA-ING-032": {"medium": 3}})
    with pytest.raises(ConfigError):
        build(tmp_path, overrides={"GVA-ING-021": {"medium": 0}})


def test_triage_settings_compat_dropped_options_are_ignored_with_a_note(tmp_path: Path) -> None:
    catalogue = build(tmp_path, overrides={"GVA-ING-023": {"ports": [22]}})
    assert entry(catalogue, "GVA-ING-023").enabled
    assert any("no longer exists" in e["message"] for e in log_for(tmp_path).tail(100, kind="load"))


def test_disabled_rules_accept_globs_and_tags(tmp_path: Path) -> None:
    catalogue = build(tmp_path, settings(disabled_rules=["gva:GVA-ING-03*", "attack.t1110.001"]))
    assert not any(entry(catalogue, f"GVA-ING-03{n}").enabled for n in range(5))
    assert not entry(catalogue, "GVA-ING-050").enabled and entry(catalogue, "GVA-ING-051").enabled


def test_a_setting_that_matches_nothing_is_a_warning(tmp_path: Path) -> None:
    build(tmp_path, settings(disabled_rules=["sigmahq:*"]))
    assert any(e["level"] == "warning" for e in log_for(tmp_path).tail(100, kind="load"))


def test_min_level_switches_lower_rules_off(tmp_path: Path) -> None:
    folder = write_rules(tmp_path / "mine", rule("low", level="low"), rule("big", level="critical"))
    catalogue = build(tmp_path, settings(min_level="high"), [folder])
    assert not entry(catalogue, "local:low").enabled and "lowest level" in entry(catalogue, "local:low").reason
    assert entry(catalogue, "local:big").enabled


# -- loading and compiling -------------------------------------------------------------------


def test_unmapped_field_is_reported_not_loaded_silently(tmp_path: Path) -> None:
    bad = rule("bad", detection={"s": {"nonsense_field": "x"}, "condition": "s"})
    catalogue = build(tmp_path, folders=[write_rules(tmp_path / "mine", bad)])
    found = entry(catalogue, "local:bad")
    assert found.compiled is None and "unmapped field" in found.reason
    assert any(skip.rule_id == "local:bad" and skip.stage == "map" for skip in catalogue.skipped)


def test_unreadable_rule_files_become_skip_reasons(tmp_path: Path) -> None:
    folder = write_rules(tmp_path / "mine", rule("fine"))
    (folder / "broken.json").write_text('{"gva": 1, "id": ', encoding="utf-8")
    (folder / "huge.yml").write_text("#" * 1_100_000, encoding="utf-8")
    catalogue = build(tmp_path, folders=[folder])
    assert entry(catalogue, "local:fine").compiled is not None
    assert len([skip for skip in catalogue.skipped if skip.where.startswith("local:")]) >= 1


# -- installed sources -----------------------------------------------------------------------


def test_installed_source_rules_load_with_folder_defaults(tmp_path: Path) -> None:
    config = source_settings()
    installed = install_source(
        config,
        {"rules/web/a.yml": SIGMA_RULE},
        folders=[{"path": "rules/web", "format": "sigma", "fieldmap": "sigma"}],
    )
    catalogue = build(tmp_path, config)
    found = entry(catalogue, "demo:11111111-1111-1111-1111-111111111111")
    assert found.spec.fieldmap == "sigma" and found.spec.provenance.license == installed.entry.license
    assert found.spec.provenance.path == "rules/web/a.yml"
    assert catalogue.source_stats["demo"].fetched_at == installed.fetched_at


def test_folder_logsource_reaches_a_sigma_rule_that_has_none(tmp_path: Path) -> None:
    bare = (
        "title: No source\nid: 33333333-3333-3333-3333-333333333333\nlevel: low\n"
        "detection:\n    s:\n        sc-status: 404\n    condition: s\n"
    )
    config = source_settings()
    install_source(
        config,
        {"rules/web/a.yml": bare},
        folders=[{"path": "rules/web", "format": "sigma", "fieldmap": "sigma", "logsource": {"category": "webserver"}}],
    )
    found = entry(build(tmp_path, config), "demo:33333333-3333-3333-3333-333333333333")
    assert found.spec.logsource.category == "webserver"


def test_folder_logsource_fills_in_only_for_rules_without_one() -> None:
    bare = make_spec(logsource=LogSource())
    given = make_spec(logsource=LogSource(product="aws", service="cloudtrail"))
    fill = LogSource(category="webserver")
    assert RuleCatalogue._fitted(bare, None, fill, "rules").logsource == fill
    assert RuleCatalogue._fitted(given, "ecs", fill, "rules").logsource.product == "aws"
    assert RuleCatalogue._fitted(given, "ecs", fill, "rules").fieldmap == "ecs"
    assert RuleCatalogue._fitted(make_spec(fieldmap="gva"), "ecs", None, "rules").fieldmap == "gva"


def test_installed_source_switched_off_is_not_loaded(tmp_path: Path) -> None:
    config = source_settings(disabled_sources=["demo"])
    install_source(config, {"rules/web/a.yml": SIGMA_RULE})
    catalogue = build(tmp_path, config)
    assert "demo" not in catalogue.source_stats


def test_a_source_without_an_install_adds_nothing(tmp_path: Path) -> None:
    assert "demo" not in build(tmp_path, source_settings()).source_stats


# -- describe --------------------------------------------------------------------------------


def test_describe_has_the_rows_the_cli_reads(tmp_path: Path) -> None:
    folder = write_rules(tmp_path / "mine", rule("x"))
    rows = {row["id"]: row for row in build(tmp_path, folders=[folder]).describe()}
    for core in ("GVA-ING-001", "GVA-ING-002", "GVA-ING-003", "GVA-ING-004", "GVA-ING-005"):
        assert core in rows and rows[core]["source"] == "gva" and rows[core]["enabled"] is True
    assert rows["GVA-ING-001"]["options"] == {"window_s": 300, "medium": 10, "high": 50}
    row = rows["GVA-ING-021"]
    assert {"id", "title", "level", "source", "format", "enabled", "logsource", "options"} <= set(row)
    assert row["logsource"] == "gva/*/network" and row["options"]["bands"] == {"medium": 20, "high": 100}
    assert rows["local:x"]["source"] == "local" and rows["local:x"]["level"] == "medium"


def test_describe_marks_switched_off_rules(tmp_path: Path) -> None:
    rows = {row["id"]: row for row in build(tmp_path, disabled=["GVA-ING-021", "GVA-ING-002"]).describe()}
    assert rows["GVA-ING-021"]["enabled"] is False and rows["GVA-ING-002"]["enabled"] is False


# -- the rules log across many ingests -------------------------------------------------------


def test_many_ingests_keep_the_update_audit_trail_in_the_log(tmp_path: Path) -> None:
    folder = write_rules(tmp_path / "mine", rule("fine"))
    for number in range(20):
        (folder / f"bad{number}.json").write_text('{"gva": 1, "id": ', encoding="utf-8")
    log = RulesLog(tmp_path / "rules-log" / "rules.log", max_bytes=20_000, backups=3)
    log.event("fetch", "fetched sigmahq", source="sigmahq", url="https://example.test/a.zip", sha256="ab" * 32)
    log.event("install", "installed sigmahq", source="sigmahq", license="DRL-1.1")
    for _ in range(3):
        RuleCatalogue.build(settings(), log, extra_dirs=[folder])
    kinds = [e["kind"] for e in log.tail(2000)]
    assert "fetch" in kinds and "install" in kinds
    # Per-rule skip lines (60 here) stay out of the file on an ordinary ingest; only summaries are written.
    assert not [e for e in log.tail(2000) if e["level"] == "debug" and e["kind"] == "skip"]
    loads = [e for e in log.tail(2000, kind="load") if e.get("skipped")]
    assert loads and all(e["reasons"] for e in loads)


# -- lazy compiling ----------------------------------------------------------------------------


def two_source_rules(tmp_path: Path) -> Path:
    cloudtrail = rule(
        "ct", logsource={"product": "aws", "service": "cloudtrail"}, fieldmap=None,
        detection={"s": {"eventName": "DeleteTrail"}, "condition": "s"},
    )  # fmt: skip
    nowhere = rule("nowhere", logsource={"product": "macos", "service": "unified"}, fieldmap=None)
    return write_rules(tmp_path / "mine", rule("web"), cloudtrail, nowhere)


def test_a_lazy_catalogue_compiles_nothing_until_asked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    real = RuleCompiler.compile
    monkeypatch.setattr(RuleCompiler, "compile", lambda self, spec: calls.append(spec.id) or real(self, spec))
    catalogue = build(tmp_path, folders=[two_source_rules(tmp_path)], lazy=True)
    local = {e.spec.id: e for e in catalogue.entries if e.origin == "local"}
    # Only the rule whose log source is unknown is settled at build time (it fails without compiling anything).
    assert "local:nowhere" in calls and "local:web" not in calls and "local:ct" not in calls
    assert local["local:web"].pending and local["local:web"].compiled is None
    assert local["local:ct"].pending and "unsupported logsource" in local["local:nowhere"].reason
    assert catalogue.get("local:web") is local["local:web"]
    catalogue.compile_all()
    assert not any(e.pending for e in catalogue.entries) and local["local:web"].compiled is not None
    assert local["local:ct"].compiled is not None


def test_a_lazy_catalogue_logs_the_same_failures_once_compiled(tmp_path: Path) -> None:
    catalogue = build(tmp_path, folders=[two_source_rules(tmp_path)], lazy=True)
    catalogue.compile_all()
    messages = [e["message"] for e in log_for(tmp_path).tail(200, kind="skip")]
    assert any(m.startswith("local: 1 rules dropped") for m in messages)
    assert any("rules can run" in e["message"] for e in log_for(tmp_path).tail(50, kind="load"))


# -- saved parse of an installed source --------------------------------------------------------


def saved_install(tmp_path: Path) -> tuple[object, object, Path]:
    config = source_settings()
    installed = install_source(config, {"rules/web/a.yml": SIGMA_RULE})
    SourceManager(config, log_for(tmp_path))._index(installed)
    return config, installed, RuleSpecCache.path(installed)


def parsed_roots(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    roots: list[Path] = []
    real = LoaderRegistry.load_dir

    def spy(self: LoaderRegistry, root: Path, *args: object, **kwargs: object) -> object:
        roots.append(Path(root))
        return real(self, root, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(LoaderRegistry, "load_dir", spy)
    return roots


def test_index_saves_the_parsed_rules_and_the_next_build_skips_parsing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config, installed, cache = saved_install(tmp_path)
    assert cache.is_file()
    roots = parsed_roots(monkeypatch)
    catalogue = build(tmp_path, config)  # type: ignore[arg-type]
    assert not [r for r in roots if "sources" in r.parts]
    found = entry(catalogue, "demo:11111111-1111-1111-1111-111111111111")
    assert found.spec.provenance.path == "rules/web/a.yml" and found.spec.provenance.commit == installed.commit  # type: ignore[attr-defined]


@pytest.mark.parametrize("damage", ["garbage", "stale_version", "other_commit", "too_big", "wrong_shape"])
def test_a_bad_cache_falls_back_to_parsing_and_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, damage: str
) -> None:
    config, _, cache = saved_install(tmp_path)
    data = cache.read_text(encoding="utf-8")
    if damage == "garbage":
        cache.write_text("{not json", encoding="utf-8")
    elif damage == "stale_version":
        cache.write_text(data.replace('"gva_version":"', '"gva_version":"old-'), encoding="utf-8")
    elif damage == "other_commit":
        cache.write_text(data.replace('"commit":"a', '"commit":"b', 1), encoding="utf-8")
    elif damage == "too_big":
        monkeypatch.setattr("gva.rules.sources.MAX_SPEC_CACHE_BYTES", 10)
    else:
        cache.write_text('{"folders": [{"rules": [{"id": "x"}]}]}', encoding="utf-8")
    roots = parsed_roots(monkeypatch)
    catalogue = build(tmp_path, config)  # type: ignore[arg-type]
    assert [r for r in roots if "sources" in r.parts]
    assert catalogue.get("demo:11111111-1111-1111-1111-111111111111") is not None
    assert any("parsing the rule files" in e["message"] for e in log_for(tmp_path).tail(100, kind="load"))


def test_a_missing_cache_parses_without_a_warning(tmp_path: Path) -> None:
    config = source_settings()
    install_source(config, {"rules/web/a.yml": SIGMA_RULE})
    build(tmp_path, config)
    notes = [e for e in log_for(tmp_path).tail(100, kind="load") if "parsing the rule files" in e["message"]]
    assert notes and all(e["level"] == "info" for e in notes)
