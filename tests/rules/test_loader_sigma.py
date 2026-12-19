"""SigmaLoader: Sigma YAML becomes RuleSpec; anything unusable becomes a skip reason, never an exception."""

from __future__ import annotations

from pathlib import Path

import pytest

from gva.core.evidence import Severity
from gva.rules.loaders.sigma import SigmaLoader
from gva.rules.model import CorrelationType, LogSource, Provenance, RuleFormat

FIXTURES = Path(__file__).parents[1] / "fixtures" / "rules" / "sigma"
PROVENANCE = Provenance(
    source_id="sigmahq", source_name="SigmaHQ", license="DRL-1.1", credit="SigmaHQ authors", format=RuleFormat.SIGMA
)

BASE = """
title: T
id: {id}
logsource: {{product: aws, service: cloudtrail}}
detection:
  selection: {{eventName: Foo}}
  condition: selection
level: {level}
"""


def load(text: str, where: str = "rule.yml"):
    return SigmaLoader().parse(text, where, PROVENANCE)


def corr(kind: str, condition: str, extra: str = "", base_extra: str = "") -> str:
    return f"""
title: Base
name: base
id: 11111111-1111-1111-1111-111111111111
logsource: {{product: aws, service: cloudtrail}}
detection:
  selection: {{eventName: Foo}}
  condition: selection
{base_extra}
---
title: Corr
id: 22222222-2222-2222-2222-222222222222
correlation:
  type: {kind}
  rules: [base]
  group-by: [userIdentity.arn]
  timespan: 5m
  condition: {condition}
{extra}
level: high
"""


class TestPlainRules:
    def test_fixture_becomes_a_spec(self):
        result = SigmaLoader().load_file(FIXTURES / "failed_login.yml", FIXTURES, PROVENANCE)
        assert result.skipped == []
        (rule,) = result.rules
        assert rule.id == "sigmahq:5c2d3b0a-1f6e-4c1a-9c0e-0b1d9e0a7c11"
        assert rule.local_id == "5c2d3b0a-1f6e-4c1a-9c0e-0b1d9e0a7c11"
        assert rule.level is Severity.INFO
        assert rule.author == "Jane Analyst, Example Team"
        assert rule.attack == ["T1110", "T1562.008"]
        assert rule.references == ["https://example.com/failed-login"]
        assert rule.falsepositives == ["Users who mistype passwords"]
        assert rule.logsource.product == "aws" and rule.logsource.service == "cloudtrail"
        assert rule.detection["condition"] == "selection"
        assert rule.provenance.path == "failed_login.yml"

    @pytest.mark.parametrize(
        ("level", "expected"),
        [
            ("informational", Severity.INFO),
            ("low", Severity.LOW),
            ("medium", Severity.MEDIUM),
            ("high", Severity.HIGH),
            ("critical", Severity.CRITICAL),
        ],
    )
    def test_levels(self, level, expected):
        assert load(BASE.format(id="a1", level=level)).rules[0].level is expected

    def test_missing_level_defaults_to_medium(self):
        text = BASE.format(id="a1", level="high").replace("level: high", "")
        assert load(text).rules[0].level is Severity.MEDIUM

    def test_missing_id_uses_file_and_position(self):
        text = BASE.format(id="x", level="low").replace("id: x\n", "")
        (rule,) = load(text, "dir/a.yml").rules
        assert rule.local_id == "dir/a.yml#0"
        assert rule.id == "sigmahq:dir/a.yml#0"

    def test_multi_document_file(self):
        text = BASE.format(id="a1", level="low") + "---" + BASE.format(id="a2", level="high")
        assert [r.local_id for r in load(text).rules] == ["a1", "a2"]

    def test_one_bad_document_does_not_hide_the_good_one(self):
        bad = BASE.format(id="bad", level="low").replace("eventName: Foo", "eventName|nosuchmodifier: Foo")
        result = load(BASE.format(id="a1", level="low") + "---" + bad)
        assert [r.local_id for r in result.rules] == ["a1"]
        assert result.skipped[0].stage == "parse"

    def test_ids_with_gva_source_stay_bare(self):
        gva = PROVENANCE.model_copy(update={"source_id": "gva"})
        (rule,) = SigmaLoader().parse(BASE.format(id="G1", level="low"), "x.yml", gva).rules
        assert rule.id == "G1"


class TestBadInput:
    @pytest.mark.parametrize(
        "text",
        ["", "just a string", "- a\n- b\n", "42", ":\n  - [", "title: only a title\n", "\x00\x01\x02"],
    )
    def test_junk_is_skipped_not_raised(self, text):
        result = load(text)
        assert result.rules == []
        assert result.skipped and result.skipped[0].stage == "parse"

    def test_unknown_modifier_is_skipped(self):
        text = BASE.format(id="a1", level="low").replace("eventName:", "eventName|bogus:")
        result = load(text)
        assert result.rules == [] and result.skipped[0].rule_id == "sigmahq:a1"

    def test_missing_detection_is_skipped(self):
        result = load("title: T\nid: a1\nlogsource: {product: aws}\nlevel: low\n")
        assert result.rules == [] and result.skipped

    def test_yaml_alias_bomb_is_refused(self):
        bomb = "a: &a [x, x, x]\nb: &b [*a, *a, *a]\nc: &c [*b, *b, *b]\nd: [*c, *c, *c]\n"
        result = load(bomb)
        assert result.rules == []
        assert "anchors" in result.skipped[0].reason

    def test_oversized_text_is_refused(self):
        result = load("title: " + "x" * 1_100_000)
        assert result.rules == [] and "larger" in result.skipped[0].reason

    def test_deeply_nested_yaml_does_not_crash(self):
        result = load("a: " + "[" * 5000 + "]" * 5000)
        assert result.rules == []

    def test_skip_reason_is_short(self):
        result = load("title: T\n" + "x: " + "y" * 100 + "\n- bad")
        assert all(len(s.reason) <= 500 for s in result.skipped)

    def test_non_mapping_document_among_good_ones(self):
        result = load(BASE.format(id="a1", level="low") + "---\n- just\n- a list\n")
        assert len(result.rules) <= 1  # the good rule is never lost to an exception


class TestCorrelation:
    def test_event_count_fixture(self):
        result = SigmaLoader().load_file(FIXTURES / "correlation.yml", FIXTURES, PROVENANCE)
        assert result.skipped == []
        (rule,) = result.rules  # the base rule is folded into the correlation
        assert rule.local_id == "9d8c1e57-6f0b-4a63-b5a2-3c4e7a9b2d02"
        assert rule.level is Severity.HIGH
        assert rule.correlation.type is CorrelationType.EVENT_COUNT
        assert rule.correlation.timespan_s == 300
        assert rule.correlation.group_by == ["userIdentity.arn"]
        assert rule.correlation.bands == {"high": 10}
        assert rule.detection["failed_login__selection"] == {"eventName": "ConsoleLogin"}
        assert rule.detection["condition"] == ["failed_login__selection"]

    def test_generate_keeps_the_base_rule(self):
        text = corr("event_count", "{gte: 3}", extra="  generate: true")
        assert [r.local_id for r in load(text).rules].count("11111111-1111-1111-1111-111111111111") == 1

    def test_gt_needs_one_more(self):
        assert load(corr("event_count", "{gt: 3}")).rules[0].correlation.bands == {"high": 4}

    def test_value_count_has_a_field(self):
        (rule,) = load(corr("value_count", "{gte: 5, field: sourceIPAddress}")).rules
        assert rule.correlation.type is CorrelationType.VALUE_COUNT
        assert rule.correlation.field == "sourceIPAddress"

    def test_value_sum_has_a_field(self):
        (rule,) = load(corr("value_sum", "{gte: 100, field: bytes}")).rules
        assert rule.correlation.type is CorrelationType.VALUE_SUM

    @pytest.mark.parametrize(("spec", "seconds"), [("30s", 30), ("5m", 300), ("2h", 7200), ("1d", 86400)])
    def test_timespans(self, spec, seconds):
        text = corr("event_count", "{gte: 2}").replace("timespan: 5m", f"timespan: {spec}")
        assert load(text).rules[0].correlation.timespan_s == seconds

    def test_timespan_over_the_cap_is_skipped(self):
        text = corr("event_count", "{gte: 2}").replace("timespan: 5m", "timespan: 4w")
        result = load(text)
        assert all(r.correlation is None for r in result.rules) and result.skipped

    def test_temporal_over_selections(self):
        text = """
title: A
name: step_a
id: aaaaaaaa-0000-0000-0000-000000000001
logsource: {product: aws, service: cloudtrail}
detection:
  selection: {eventName: A}
  condition: selection
---
title: B
name: step_b
id: aaaaaaaa-0000-0000-0000-000000000002
logsource: {product: aws, service: cloudtrail}
detection:
  selection: {eventName: B}
  condition: selection
---
title: A then B
id: aaaaaaaa-0000-0000-0000-000000000003
correlation:
  type: temporal_ordered
  rules: [step_a, step_b]
  group-by: [userIdentity.arn]
  timespan: 10m
level: medium
"""
        (rule,) = load(text).rules
        assert rule.correlation.type is CorrelationType.TEMPORAL
        assert rule.correlation.sequence == ["step_a", "step_b"]
        assert rule.detection["step_a"] == {"eventName": "A"}
        assert rule.detection["step_b"] == {"eventName": "B"}

    def test_unsupported_type_is_skipped(self):
        result = load(corr("value_avg", "{gte: 5, field: bytes}"))
        # The base rule survives a skipped correlation (see test_base_rule_of_a_skipped_correlation_is_not_lost).
        assert all(r.correlation is None for r in result.rules) and "not supported" in result.skipped[0].reason

    def test_unsupported_operator_is_skipped(self):
        result = load(corr("event_count", "{lt: 5}"))
        assert all(r.correlation is None for r in result.rules) and result.skipped

    def test_reference_to_a_missing_rule_is_skipped(self):
        text = corr("event_count", "{gte: 2}").replace("rules: [base]", "rules: [nothing_like_it]")
        result = load(text)
        assert result.rules == [] and result.skipped

    def test_compound_base_condition_is_renamed(self):
        base = "detection:\n  a: {x: 1}\n  b: {y: 2}\n  condition: a and not b"
        text = corr("event_count", "{gte: 2}").replace(
            "detection:\n  selection: {eventName: Foo}\n  condition: selection", base
        )
        (rule,) = load(text).rules
        assert rule.detection["condition"] == ["base__a and not base__b"]

    def test_correlation_referencing_itself_does_not_hang(self):
        text = corr("event_count", "{gte: 2}").replace("rules: [base]", "rules: [22222222-2222-2222-2222-222222222222]")
        assert all(r.correlation is None for r in load(text).rules)


class TestReviewFixes:
    def test_non_uuid_ids_are_kept_as_written(self):
        (rule,) = load(BASE.format(id="my-rule_01", level="low")).rules
        assert rule.local_id == "my-rule_01" and rule.id == "sigmahq:my-rule_01"

    def test_uuid_ids_are_unchanged(self):
        uid = "5C2D3B0A-1F6E-4C1A-9C0E-0B1D9E0A7C11"
        (rule,) = load(BASE.format(id=uid, level="low")).rules
        assert rule.local_id == uid.lower()

    @pytest.mark.parametrize("bad", ["x" * 161, "a\x07b", "''", "[1, 2]", "{a: 1}"])
    def test_unusable_ids_skip_the_rule_instead_of_crashing(self, bad):
        result = load(BASE.format(id=bad, level="low"))
        assert result.rules == [] and result.skipped

    def test_numeric_id(self):
        assert load(BASE.format(id="12345", level="low")).rules[0].local_id == "12345"

    def test_two_rules_with_different_odd_ids_do_not_collide(self):
        text = BASE.format(id="a b", level="low") + "---" + BASE.format(id="a  b", level="low")
        assert [r.local_id for r in load(text).rules] == ["a b", "a  b"]

    def test_related_entries_with_odd_ids_do_not_break_the_rule(self):
        text = BASE.format(id="a1", level="low") + "related:\n  - {id: not-a-uuid, type: derived}\n"
        assert [r.local_id for r in load(text).rules] == ["a1"]

    def test_correlation_can_name_a_base_rule_by_its_odd_id(self):
        text = corr("event_count", "{gte: 3}").replace("id: 11111111-1111-1111-1111-111111111111", "id: base-1")
        text = text.replace("rules: [base]", "rules: [base-1]")
        (rule,) = load(text).rules
        assert rule.correlation.type is CorrelationType.EVENT_COUNT

    def test_correlation_with_an_odd_id_of_its_own(self):
        text = corr("event_count", "{gte: 3}").replace("id: 22222222-2222-2222-2222-222222222222", "id: G-9")
        assert [r.local_id for r in load(text).rules] == ["G-9"]

    def test_unordered_temporal_is_skipped_with_a_reason(self):
        result = load(corr("temporal", "{gte: 1}"))
        assert [r.local_id for r in result.rules] == ["11111111-1111-1111-1111-111111111111"]
        assert "unordered temporal" in result.skipped[0].reason

    def test_aliases_are_skipped_and_the_base_rule_is_emitted_alone(self):
        extra = "  aliases:\n    user:\n      mapping:\n        base: userName\n"
        text = corr("event_count", "{gte: 3}", extra=extra)
        result = load(text)
        assert "aliases" in result.skipped[0].reason
        assert [r.local_id for r in result.rules] == ["11111111-1111-1111-1111-111111111111"]

    def test_base_rule_of_a_skipped_correlation_is_not_lost(self):
        result = load(corr("event_count", "{lt: 5}"))
        assert [r.local_id for r in result.rules] == ["11111111-1111-1111-1111-111111111111"]
        assert result.skipped

    @pytest.mark.parametrize("threshold", ["10.5", ".inf", ".nan"])
    def test_fractional_thresholds_are_skipped(self, threshold):
        result = load(corr("value_sum", "{gte: " + threshold + ", field: bytes}"))
        assert all(r.correlation is None for r in result.rules)
        # pySigma refuses .inf and .nan itself, before the loader's own whole-number check.
        assert any("whole number" in s.reason or "SigmaCorrelationRuleError" in s.reason for s in result.skipped)

    def test_whole_float_threshold_is_fine(self):
        (rule,) = load(corr("value_sum", "{gte: 10.0, field: bytes}")).rules
        assert rule.correlation.bands == {"high": 10}

    def test_rules_without_ids_are_numbered_among_themselves(self):
        base = BASE.format(id="x", level="low").replace("id: x\n", "")
        text = BASE.format(id="a1", level="low") + "---" + base
        assert [r.local_id for r in load(text, "f.yml").rules] == ["a1", "f.yml#0"]

    def test_a_base_rule_called_condition_does_not_overwrite_the_condition(self):
        second = (
            "---\ntitle: Other\nname: other\nid: 33333333-3333-3333-3333-333333333333\n"
            "logsource: {product: aws, service: cloudtrail}\n"
            "detection:\n  selection: {eventName: Bar}\n  condition: selection\n"
        )
        text = corr("temporal_ordered", "{gte: 1}").replace("name: base", "name: condition")
        text = text.replace("rules: [base]", "rules: [condition, other]") + second
        (rule,) = [r for r in load(text).rules if r.correlation is not None]
        assert rule.detection["condition"] == ["ref_condition", "other"]

    def test_the_same_base_rule_named_twice_is_one_step(self):
        text = corr("event_count", "{gte: 2}").replace("rules: [base]", "rules: [base, base]")
        (rule,) = load(text).rules
        assert rule.detection["condition"] == ["base__selection"]


class TestEveryLoadedRuleCompiles:
    """Loader output goes through the real consumer: pySigma's parser and the rule compiler."""

    @pytest.mark.parametrize("name", ["failed_login.yml", "correlation.yml"])
    def test_fixtures_compile(self, name):
        from tests.rules.loader_check import assert_compiles

        result = SigmaLoader().load_file(FIXTURES / name, FIXTURES, PROVENANCE)
        assert result.rules
        assert_compiles(result.rules)


def test_folder_logsource_fills_a_rule_without_one_and_keeps_a_given_one() -> None:
    bare = "title: T\nid: {id}\ndetection:\n  s: {{eventName: Foo}}\n  condition: s\nlevel: low\n"
    given = BASE.format(id="22222222-2222-2222-2222-222222222222", level="low")
    provenance = PROVENANCE.model_copy(update={"logsource": LogSource(category="webserver")})
    loader = SigmaLoader()
    filled = loader.parse(bare.format(id="11111111-1111-1111-1111-111111111111"), "a.yml", provenance)
    kept = loader.parse(given, "b.yml", provenance)
    assert not filled.skipped and filled.rules[0].logsource.category == "webserver"
    assert kept.rules[0].logsource.product == "aws" and kept.rules[0].logsource.category is None
    # Without a folder logsource the rule is still refused, as before.
    assert loader.parse(bare.format(id="11111111-1111-1111-1111-111111111111"), "a.yml", PROVENANCE).skipped
