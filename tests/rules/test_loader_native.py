"""NativeLoader: GVA's own rule format, in JSON and YAML, with a strict key list."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from gva.core.evidence import Severity
from gva.rules.loaders.native import NativeLoader
from gva.rules.model import Provenance, RuleFormat

FIXTURES = Path(__file__).parents[1] / "fixtures" / "rules" / "native"
PROVENANCE = Provenance(
    source_id="gva", source_name="GVA pack", license="Apache-2.0", credit="GVA contributors", format=RuleFormat.NATIVE
)
LOCAL = PROVENANCE.model_copy(update={"source_id": "local"})

RULE = {
    "gva": 1,
    "id": "R-1",
    "title": "T",
    "level": "high",
    "logsource": {"product": "gva", "category": "web"},
    "detection": {"selection": {"status": 500}, "condition": "selection"},
}


def load(data, provenance=PROVENANCE, where="r.json"):
    text = data if isinstance(data, str) else json.dumps(data)
    return NativeLoader().parse(text, where, provenance)


class TestGoodInput:
    def test_json_and_yaml_forms_give_equal_specs(self):
        loader = NativeLoader()
        as_json = loader.load_file(FIXTURES / "ssh_scan.json", FIXTURES, PROVENANCE)
        as_yaml = loader.load_file(FIXTURES / "ssh_scan.yml", FIXTURES, PROVENANCE)
        assert as_json.skipped == [] and as_yaml.skipped == []
        a, b = as_json.rules[0], as_yaml.rules[0]
        assert a.model_dump(exclude={"provenance"}) == b.model_dump(exclude={"provenance"})
        assert a.id == "GVA-NET-001" and a.level is Severity.MEDIUM
        assert a.subject_fields == ["src_ip"] and a.attack == ["T1046"]

    def test_local_source_prefixes_the_id(self):
        (rule,) = load(RULE, LOCAL).rules
        assert rule.id == "local:R-1" and rule.local_id == "R-1"

    def test_replaces_is_kept(self):
        (rule,) = load({**RULE, "replaces": "sigmahq:abc"}, LOCAL).rules
        assert rule.replaces == "sigmahq:abc"

    def test_fieldmap_and_family(self):
        (rule,) = load({**RULE, "fieldmap": "ecs", "family": "web"}).rules
        assert rule.fieldmap == "ecs" and rule.family == "web"

    def test_correlation_block(self):
        corr = {"type": "event_count", "group_by": ["src_ip"], "timespan_s": 60, "bands": {"high": 5}}
        (rule,) = load({**RULE, "correlation": corr}).rules
        assert rule.correlation.timespan_s == 60

    def test_list_of_rules(self):
        result = load([RULE, {**RULE, "id": "R-2"}])
        assert [r.local_id for r in result.rules] == ["R-1", "R-2"]

    def test_yaml_text_equals_json_text(self):
        assert load(yaml.safe_dump(RULE)).rules[0] == load(RULE).rules[0]


class TestSniff:
    @pytest.mark.parametrize(
        "text",
        ["gva: 1\nid: x\n", '{"gva": 1, "id": "x"}', '{"gva":1}', "title: t\ngva: 1\n", "- gva: 1\n  id: x\n"],
    )
    def test_marked_files_are_native(self, text):
        assert NativeLoader().sniff(text)

    @pytest.mark.parametrize(
        "text", ["title: sigma\ndetection: {}\n", "gva: 2\n", "gvax: 1\n", "gva: 10\n", "notgva: 1\n", ""]
    )
    def test_other_files_are_not(self, text):
        assert not NativeLoader().sniff(text)


class TestRefused:
    def test_unknown_key(self):
        result = load({**RULE, "surprise": 1})
        assert result.rules == [] and "surprise" in result.skipped[0].reason
        assert result.skipped[0].stage == "parse"

    @pytest.mark.parametrize("key", ["local_id", "provenance"])
    def test_loader_owned_keys(self, key):
        result = load({**RULE, key: "x"})
        assert result.rules == [] and key in result.skipped[0].reason

    @pytest.mark.parametrize("marker", [2, 0, True, "1", None])
    def test_wrong_marker(self, marker):
        assert load({**RULE, "gva": marker}).rules == []

    def test_missing_marker(self):
        data = {k: v for k, v in RULE.items() if k != "gva"}
        assert load(data).rules == []

    @pytest.mark.parametrize("bad_id", [None, "", "   ", 5, ["a"]])
    def test_bad_id(self, bad_id):
        assert load({**RULE, "id": bad_id}).rules == []

    def test_bad_level(self):
        assert load({**RULE, "level": "catastrophic"}).rules == []

    def test_detection_without_condition(self):
        assert load({**RULE, "detection": {"selection": {"a": 1}}}).rules == []

    def test_bad_correlation(self):
        corr = {"type": "value_count", "timespan_s": 60, "bands": {"high": 5}}  # no field
        assert load({**RULE, "correlation": corr}).rules == []

    @pytest.mark.parametrize(
        "text", ["", "[]", "{}", "null", "42", '"gva: 1"', "{not json", "gva: 1\n\tbad: [", "\x00"]
    )
    def test_junk_never_raises(self, text):
        result = load(text)
        assert result.rules == [] and result.skipped

    def test_alias_bomb(self):
        result = load("gva: 1\nid: x\na: &a [1]\nb: [*a, *a]\n")
        assert result.rules == [] and "anchors" in result.skipped[0].reason

    def test_oversized(self):
        assert load("gva: 1\nid: " + "x" * 1_100_000).rules == []

    def test_very_deep_json(self):
        assert load("[" * 100_000).rules == []

    def test_too_many_rules_in_one_file(self):
        assert load([RULE] * 1001).rules == []

    def test_one_bad_rule_in_a_list_keeps_the_rest(self):
        result = load([RULE, {**RULE, "id": "R-2", "level": "nope"}, "not a rule"])
        assert [r.local_id for r in result.rules] == ["R-1"]
        assert len(result.skipped) == 2

    def test_overlong_fields_are_refused(self):
        assert load({**RULE, "title": "t" * 301}).rules == []
        assert load({**RULE, "id": "x" * 161}, LOCAL).rules == []


@pytest.mark.parametrize("name", ["ssh_scan.json", "ssh_scan.yml"])
def test_every_fixture_rule_compiles(name):
    from tests.rules.loader_check import assert_compiles

    result = NativeLoader().load_file(FIXTURES / name, FIXTURES, PROVENANCE)
    assert result.rules
    assert_compiles(result.rules)
