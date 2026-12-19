"""The rule model: ids, pattern matching, user overrides and the shape checks on correlations."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from gva.core.evidence import Severity
from gva.rules.model import (
    Correlation,
    CorrelationType,
    LoadResult,
    LogSource,
    Provenance,
    RuleFormat,
    RuleOverride,
    RuleSkipped,
    RuleSpec,
    SkipReason,
)

GVA = Provenance(source_id="gva", source_name="GVA pack", license="Apache-2.0", credit="GVA", format=RuleFormat.NATIVE)
SIGMAHQ = Provenance(
    source_id="sigmahq",
    source_name="SigmaHQ",
    license="DRL-1.1",
    credit="SigmaHQ contributors",
    repo="https://github.com/SigmaHQ/sigma",
    commit="0123abcd",
    format=RuleFormat.SIGMA,
)


def make_spec(local_id: str = "GVA-ING-021", provenance: Provenance = GVA, **changes: object) -> RuleSpec:
    """A valid rule; ``changes`` replace any field. Shared with the registry tests."""
    data: dict[str, object] = {
        "id": RuleSpec.full_id(provenance.source_id, local_id),
        "local_id": local_id,
        "title": "Port scan",
        "level": Severity.MEDIUM,
        "logsource": LogSource(product="vpc_flow"),
        "detection": {"selection": {"action": "REJECT"}, "condition": "selection"},
        "provenance": provenance,
    }
    data.update(changes)
    return RuleSpec(**data)  # type: ignore[arg-type]


def counting(bands: dict[str, int] | None = None, timespan_s: int = 300) -> Correlation:
    return Correlation(
        type=CorrelationType.EVENT_COUNT,
        group_by=["src"],
        timespan_s=timespan_s,
        bands=bands or {"medium": 50, "high": 100},
    )


# --- ids ------------------------------------------------------------------------------------------


def test_full_id_keeps_gva_pack_ids_bare_and_prefixes_others() -> None:
    assert RuleSpec.full_id("gva", "GVA-ING-021") == "GVA-ING-021"
    assert RuleSpec.full_id("sigmahq", "abc") == "sigmahq:abc"
    assert RuleSpec.full_id("local", "my-rule") == "local:my-rule"


def test_gva_rule_answers_to_bare_and_prefixed_id_only() -> None:
    assert make_spec().answers_to() == {"GVA-ING-021", "gva:GVA-ING-021"}
    upstream = make_spec("abc", SIGMAHQ)
    assert upstream.answers_to() == {"sigmahq:abc"}


# --- matches ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "pattern",
    ["GVA-ING-021", "gva:GVA-ING-021", " GVA-ING-021 ", "GVA*", "*", "attack.t1046", "ATTACK.T1046"],
)
def test_matches_accepts_ids_globs_and_tags(pattern: str) -> None:
    rule = make_spec(tags=["attack.t1046"])
    assert rule.matches(pattern)


@pytest.mark.parametrize("pattern", ["", "   ", "GVA-ING-022", "gva:GVA-ING-02", "attack.t1110", "sigmahq:*", "["])
def test_matches_refuses_other_names_blank_and_malformed_patterns(pattern: str) -> None:
    rule = make_spec(tags=["attack.t1046"])
    assert not rule.matches(pattern)


def test_matches_glob_on_upstream_id_and_tag_is_not_a_substring() -> None:
    rule = make_spec("x_aws_console", SIGMAHQ, tags=["attack.t1110"])
    assert rule.matches("sigmahq:*aws*")
    assert not rule.matches("aws")  # substrings of the id are not a match
    assert not rule.matches("attack.t111")  # tags are exact, not prefixes


def test_matches_very_long_glob_does_not_crash() -> None:
    assert not make_spec().matches("*" * 5000 + "Z")


# --- overrides ----------------------------------------------------------------------------------


def test_override_level_only_changes_level() -> None:
    original = make_spec()
    changed = original.with_override(RuleOverride(level="high"))
    assert changed.level is Severity.HIGH
    assert changed.model_dump(exclude={"level"}) == original.model_dump(exclude={"level"})
    assert original.level is Severity.MEDIUM  # the original is untouched


def test_override_bands_and_window_change_the_correlation_only() -> None:
    original = make_spec(correlation=counting())
    changed = original.with_override(RuleOverride(bands={"medium": 30}, timespan_s=600, group_by=["dst"]))
    assert changed.correlation is not None
    assert changed.correlation.bands == {"medium": 30}
    assert changed.correlation.timespan_s == 600
    assert changed.correlation.group_by == ["dst"]
    assert changed.level is original.level
    assert original.correlation is not None and original.correlation.bands == {"medium": 50, "high": 100}


def test_override_level_renames_the_top_band_of_a_correlation() -> None:
    original = make_spec(correlation=counting())
    changed = original.with_override(RuleOverride(level="critical"))
    assert changed.correlation is not None and changed.correlation.bands == {"medium": 50, "critical": 100}
    assert changed.correlation.severity_for(120) is Severity.CRITICAL
    # A lower band that already has the new name is replaced by the renamed top band.
    merged = make_spec(correlation=counting({"medium": 5, "high": 20, "critical": 90})).with_override(
        RuleOverride(level="medium")
    )
    assert merged.correlation is not None and merged.correlation.bands == {"high": 20, "medium": 90}
    # Explicit bands win over the level.
    both = original.with_override(RuleOverride(level="critical", bands={"high": 10}))
    assert both.correlation is not None and both.correlation.bands == {"high": 10}


def test_override_group_by_on_plain_rule_sets_subject_fields() -> None:
    changed = make_spec().with_override(RuleOverride(group_by=["principal"]))
    assert changed.subject_fields == ["principal"]


def test_override_empty_is_a_copy_with_nothing_changed() -> None:
    original = make_spec(correlation=counting())
    assert original.with_override(RuleOverride()).model_dump() == original.model_dump()


@pytest.mark.parametrize("override", [RuleOverride(bands={"medium": 5}), RuleOverride(timespan_s=60)])
def test_override_window_or_bands_on_plain_rule_is_refused(override: RuleOverride) -> None:
    with pytest.raises(ValueError, match="has no correlation"):
        make_spec().with_override(override)


def test_override_bands_that_break_the_correlation_are_refused() -> None:
    with pytest.raises(ValidationError):
        make_spec(correlation=counting()).with_override(RuleOverride(bands={"medium": 0}))


def test_override_rejects_unknown_keys_and_bad_values() -> None:
    assert RuleOverride(enabled=False).enabled is False
    with pytest.raises(ValidationError):
        RuleOverride(fieldmap="ecs")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        RuleOverride(level="loud")
    with pytest.raises(ValidationError):
        RuleOverride(timespan_s=0)
    with pytest.raises(ValidationError):
        RuleOverride(timespan_s=10**9)


# --- correlations -------------------------------------------------------------------------------


def test_bands_are_normalised_and_checked() -> None:
    assert counting({" HIGH ": 100}).bands == {"high": 100}
    with pytest.raises(ValidationError):
        counting({"severe": 10})
    with pytest.raises(ValidationError):
        counting({"high": 0})
    with pytest.raises(ValidationError):
        Correlation(type=CorrelationType.EVENT_COUNT, timespan_s=60, bands={})


def test_value_correlations_need_a_field() -> None:
    for kind in (CorrelationType.VALUE_COUNT, CorrelationType.VALUE_SUM):
        with pytest.raises(ValidationError, match="needs a field"):
            Correlation(type=kind, timespan_s=60, bands={"low": 1})
    ok = Correlation(type=CorrelationType.VALUE_SUM, field="bytes", timespan_s=60, bands={"low": 1})
    assert ok.field == "bytes"


def test_temporal_needs_two_steps_in_order() -> None:
    with pytest.raises(ValidationError, match="at least two"):
        Correlation(type=CorrelationType.TEMPORAL, timespan_s=60, bands={"low": 1}, sequence=["one"])
    ok = Correlation(type=CorrelationType.TEMPORAL, timespan_s=60, bands={"low": 1}, sequence=["a", "b"])
    assert ok.sequence == ["a", "b"]


@pytest.mark.parametrize("timespan", [0, -1, 7 * 86_400 + 1])
def test_timespan_out_of_range_is_refused(timespan: int) -> None:
    with pytest.raises(ValidationError):
        counting(timespan_s=timespan)


def test_too_many_group_keys_is_refused() -> None:
    with pytest.raises(ValidationError):
        Correlation(
            type=CorrelationType.EVENT_COUNT,
            group_by=[f"f{i}" for i in range(9)],
            timespan_s=60,
            bands={"low": 1},
        )


@pytest.mark.parametrize(
    ("value", "expected"),
    [(0, None), (9, None), (10, Severity.MEDIUM), (99, Severity.MEDIUM), (100, Severity.HIGH), (10**9, Severity.HIGH)],
)
def test_severity_for_picks_the_highest_band_reached(value: float, expected: Severity | None) -> None:
    bands = {"medium": 10, "high": 100}
    assert counting(bands).severity_for(value) is expected


# --- rule shape ---------------------------------------------------------------------------------


def test_rule_needs_a_condition() -> None:
    with pytest.raises(ValidationError, match="condition"):
        make_spec(detection={"selection": {"a": 1}})


def test_rule_accepts_condition_as_a_list() -> None:
    assert make_spec(detection={"selection": {"a": 1}, "condition": ["selection"]}).detection["condition"]


def test_rule_refuses_unknown_fields_and_oversize_text() -> None:
    with pytest.raises(ValidationError):
        make_spec(unexpected=True)
    with pytest.raises(ValidationError):
        make_spec(title="x" * 301)
    with pytest.raises(ValidationError):
        make_spec(description="x" * 4001)
    with pytest.raises(ValidationError):
        make_spec(id="x" * 201)
    with pytest.raises(ValidationError):
        make_spec(level=9)


def test_provenance_is_frozen() -> None:
    with pytest.raises(ValidationError):
        GVA.source_id = "other"  # type: ignore[misc]


def test_log_source_label_fills_gaps_with_stars() -> None:
    assert LogSource(product="aws", category="cloudtrail").label() == "aws/*/cloudtrail"
    assert LogSource().label() == "*/*/*"


# --- load results -------------------------------------------------------------------------------


def test_load_result_extend_and_skip_truncate_long_text() -> None:
    first = LoadResult(rules=[make_spec()])
    second = LoadResult()
    second.skip("x" * 1000, "parse", "y" * 1000, rule_id="a:b")
    first.extend(second)
    assert len(first.rules) == 1
    (skip,) = first.skipped
    assert len(skip.where) == 300 and len(skip.reason) == 500
    assert skip.rule_id == "a:b" and skip.stage == "parse"


def test_rule_skipped_keeps_stage_and_truncates_reason() -> None:
    exc = RuleSkipped("map", "z" * 900)
    assert exc.stage == "map" and len(exc.reason) == 500
    assert str(exc) == "z" * 900  # the message itself is not cut


def test_skip_reason_never_raises_on_absurd_text() -> None:
    nasty = (
        "\x00\x1b[31m"
        + "\u202e"
        + "é" * 20_000
        + "\udcff".encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    )
    skip = SkipReason(where=nasty, rule_id=nasty, stage="parse", reason=nasty)
    assert len(skip.where) == 300 and len(skip.reason) == 500 and len(skip.rule_id or "") == 200
    assert not any(ch in skip.where for ch in "\x00\x1b\u202e") and skip.where.endswith("\u2026")
    assert SkipReason(where="", stage="map", reason="").rule_id is None
    assert SkipReason(where="a\nb", stage="map", reason="short").where == "a\ufffdb"
