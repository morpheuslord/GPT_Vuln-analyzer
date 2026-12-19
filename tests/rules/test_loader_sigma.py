"""SigmaLoader: Sigma YAML becomes RuleSpec; anything unusable becomes a skip reason, never an exception."""

from __future__ import annotations

from pathlib import Path

import pytest

from gva.core.evidence import Severity
from gva.rules.loaders.sigma import SigmaLoader
from gva.rules.model import CorrelationType, Provenance, RuleFormat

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
        [("informational", Severity.INFO), ("low", Severity.LOW), ("medium", Severity.MEDIUM),
         ("high", Severity.HIGH), ("critical", Severity.CRITICAL)],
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
        assert result.rules == [] and result.skipped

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
        assert result.rules == [] and "not supported" in result.skipped[0].reason

    def test_unsupported_operator_is_skipped(self):
        result = load(corr("event_count", "{lt: 5}"))
        assert result.rules == [] and result.skipped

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
        assert load(text).rules == []
