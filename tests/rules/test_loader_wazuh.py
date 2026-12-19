"""Wazuh XML loader: good rules, rules it must refuse, and hostile or absurd input."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from gva.core.evidence import Severity
from gva.rules.loaders.base import LoaderRegistry
from gva.rules.loaders.wazuh import OsPattern, WazuhXmlLoader, _Unsupported
from gva.rules.model import CorrelationType, LoadResult, Provenance, RuleFormat, RuleSpec

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "rules" / "wazuh"


@pytest.fixture
def loader() -> WazuhXmlLoader:
    return WazuhXmlLoader()


@pytest.fixture
def prov() -> Provenance:
    return Provenance(
        source_id="wazuh",
        source_name="Wazuh ruleset",
        license="GPL-2.0",
        credit="Wazuh, Inc.",
        repo="https://github.com/wazuh/wazuh",
        format=RuleFormat.WAZUH_XML,
    )


def rule_xml(*rules: str, group: str = "syslog,sshd,") -> str:
    return f'<group name="{group}">' + "".join(rules) + "</group>"


def by_local_id(result: LoadResult) -> dict[str, RuleSpec]:
    return {r.local_id: r for r in result.rules}


def reasons(result: LoadResult) -> dict[str | None, str]:
    return {s.rule_id: s.reason for s in result.skipped}


def parse(loader: WazuhXmlLoader, prov: Provenance, xml: str) -> LoadResult:
    return loader.parse(xml, "test.xml", prov)


def only_rule(loader: WazuhXmlLoader, prov: Provenance, body: str, attrs: str = 'id="100" level="5"') -> RuleSpec:
    result = parse(loader, prov, rule_xml(f"<rule {attrs}>{body}</rule>"))
    assert len(result.rules) == 1, result.skipped
    return result.rules[0]


def skip_reason(loader: WazuhXmlLoader, prov: Provenance, body: str, attrs: str = 'id="100" level="5"') -> str:
    result = parse(loader, prov, rule_xml(f"<rule {attrs}>{body}</rule>"))
    assert not result.rules
    assert len(result.skipped) == 1
    return result.skipped[0].reason


# ---- real-shaped files -------------------------------------------------------------------------


class TestSshdFixture:
    @pytest.fixture
    def result(self, loader: WazuhXmlLoader, prov: Provenance) -> LoadResult:
        return loader.load_file(FIXTURES / "sshd_rules.xml", FIXTURES, prov)

    def test_plain_match_rule(self, result: LoadResult) -> None:
        rule = by_local_id(result)["5710"]
        assert rule.id == "wazuh:5710"
        assert rule.level is Severity.LOW
        assert rule.fieldmap == "wazuh"
        assert rule.logsource.service == "sshd"
        # The parent (rule 5700) only says "decoded as sshd", which becomes a program test.
        assert rule.detection["condition"] == "(r5710_0) and (r5700_0)"
        assert rule.detection["r5710_0"] == {"message|contains": ["illegal user", "invalid user"]}
        assert rule.detection["r5700_0"] == {"program": ["sshd"]}
        assert rule.attack == ["T1110.001", "T1021.004"]
        assert "attack.t1110.001" in rule.tags
        assert {"syslog", "sshd", "authentication_failed", "invalid_login"} <= set(rule.tags)
        assert rule.provenance.path == "sshd_rules.xml"
        assert rule.author == "Wazuh, Inc."

    def test_match_and_regex_are_anded(self, result: LoadResult) -> None:
        rule = by_local_id(result)["5702"]
        assert rule.detection["r5702_0"] == {"message|startswith": ["reverse mapping"]}
        assert rule.detection["r5702_1"] == {"message|contains": ["failed - POSSIBLE BREAK"]}
        assert rule.detection["condition"] == "(r5702_0 and r5702_1) and (r5700_0)"

    def test_frequency_rule_becomes_event_count(self, result: LoadResult) -> None:
        rule = by_local_id(result)["5712"]
        assert rule.level is Severity.HIGH
        assert rule.correlation is not None
        assert rule.correlation.type is CorrelationType.EVENT_COUNT
        assert rule.correlation.group_by == ["src_ip"]
        assert rule.correlation.timespan_s == 120
        assert rule.correlation.bands == {"high": 8}
        # It counts the events of its parent rule.
        # The parent (rule 5700) only says "decoded as sshd", which becomes a program test.
        assert rule.detection["condition"] == "(r5710_0) and (r5700_0)"
        assert rule.detection["r5710_0"] == {"message|contains": ["illegal user", "invalid user"]}
        assert rule.detection["r5700_0"] == {"program": ["sshd"]}
        assert rule.references == ["https://example.org/ssh-brute-force"]

    def test_frequency_rule_waiting_for_a_two_part_parent(self, result: LoadResult) -> None:
        rule = by_local_id(result)["5703"]
        assert rule.correlation is not None
        assert rule.correlation.bands == {"high": 6}
        assert rule.detection["condition"] == "(r5702_0 and r5702_1) and (r5700_0)"

    def test_critical_level(self, result: LoadResult) -> None:
        assert by_local_id(result)["5707"].level is Severity.CRITICAL

    def test_silencing_and_decoder_only_rules_are_skipped_with_reasons(self, result: LoadResult) -> None:
        loaded = by_local_id(result)
        assert "5709" not in loaded
        assert "5700" not in loaded
        skipped = reasons(result)
        assert "silencing" in skipped["wazuh:5709"]
        assert "silencing" in skipped["wazuh:5700"]

    def test_every_rule_credits_its_source(self, result: LoadResult) -> None:
        assert result.rules
        assert all(r.provenance.license == "GPL-2.0" and r.provenance.source_id == "wazuh" for r in result.rules)


class TestWebFixture:
    @pytest.fixture
    def result(self, loader: WazuhXmlLoader, prov: Provenance) -> LoadResult:
        return loader.load_file(FIXTURES / "web_rules.xml", FIXTURES, prov)

    def test_logsource_is_webserver(self, result: LoadResult) -> None:
        assert by_local_id(result)["31103"].logsource.category == "webserver"

    def test_repeated_url_tags_are_alternatives(self, result: LoadResult) -> None:
        values = by_local_id(result)["31103"].detection["r31103_0"]["url|contains"]
        assert "select+" in values and "null,null" in values and "xp_cmdshell" in values
        assert "" not in values  # the trailing "|" at the end of a tag adds nothing

    def test_sigma_wildcards_and_backslashes_are_escaped(self, result: LoadResult) -> None:
        php = by_local_id(result)["31110"].detection["r31110_0"]["url|contains"]
        assert php == ["\\?-d", "\\?-s"]
        attack = by_local_id(result)["31104"].detection["r31104_0"]["url|contains"]
        assert "..\\\\.." in attack  # the XML has ..\.. ; Sigma needs the backslash doubled

    def test_regex_escapes_translate(self, result: LoadResult) -> None:
        detection = by_local_id(result)["31109"].detection
        assert detection["r31109_0"] == {"url|contains": ["+as+varchar"]}
        pattern = detection["r31109_1"]["message|re"][0]
        assert pattern == "%2Bchar\\([0-9]+\\)%2Bchar\\([0-9]+\\)"

    def test_if_sid_with_several_parents_is_an_or(self, result: LoadResult) -> None:
        rule = by_local_id(result)["31106"]
        assert rule.detection["r31106_0"] == {"id|startswith": ["200"]}
        assert " or " in rule.detection["condition"]
        assert {"r31103_0", "r31104_0"} <= set(rule.detection)

    def test_start_anchored_id_with_alternatives(self, result: LoadResult) -> None:
        assert by_local_id(result)["31101"].detection["r31101_0"] == {"id|startswith": ["4"]}

    def test_unsupported_tag_skips_the_rule_and_its_children(self, result: LoadResult) -> None:
        loaded = by_local_id(result)
        assert "31108" not in loaded and "31120" not in loaded
        skipped = reasons(result)
        assert "compiled_rule" in skipped["wazuh:31108"]
        assert "cannot run" in skipped["wazuh:31120"] and "compiled_rule" in skipped["wazuh:31120"]


class TestAcrossFiles:
    def test_single_file_parse_reports_the_missing_parent(self, loader: WazuhXmlLoader, prov: Provenance) -> None:
        result = loader.load_file(FIXTURES / "cross" / "0020-child.xml", FIXTURES / "cross", prov)
        assert not result.rules
        assert "7000" in result.skipped[0].reason
        assert "not in the loaded rule files" in result.skipped[0].reason

    def test_load_folder_resolves_parents_in_other_files(self, loader: WazuhXmlLoader, prov: Provenance) -> None:
        result = LoaderRegistry().load_dir(FIXTURES / "cross", prov, fmt=RuleFormat.WAZUH_XML)
        rule = by_local_id(result)["7001"]
        assert rule.provenance.path == "0020-child.xml"
        assert rule.detection["r7000_0"] == {"message|contains": ["app-guard:"]}
        assert rule.detection["r7001_0"] == {"message|contains": ["policy violation"]}
        assert rule.detection["condition"] == "(r7001_0) and (r7000_0)"

    def test_parse_files_takes_texts_directly(self, loader: WazuhXmlLoader, prov: Provenance) -> None:
        parent = rule_xml('<rule id="1" level="0"><match>a</match></rule>')
        child = rule_xml('<rule id="2" level="4"><if_sid>1</if_sid><match>b</match></rule>')
        result = loader.parse_files([("a.xml", parent), ("b.xml", child)], prov)
        assert [r.local_id for r in result.rules] == ["2"]

    def test_duplicate_id_across_files_keeps_the_first(self, loader: WazuhXmlLoader, prov: Provenance) -> None:
        one = rule_xml('<rule id="1" level="4"><match>a</match></rule>')
        two = rule_xml('<rule id="1" level="9"><match>b</match></rule>')
        result = loader.parse_files([("a.xml", one), ("b.xml", two)], prov)
        assert len(result.rules) == 1 and result.rules[0].level is Severity.LOW
        assert "already defined in a.xml" in result.skipped[0].reason

    def test_load_folder_missing_directory(self, loader: WazuhXmlLoader, prov: Provenance, tmp_path: Path) -> None:
        result = LoaderRegistry().load_dir(tmp_path / "nope", prov, fmt=RuleFormat.WAZUH_XML)
        assert not result.rules and "does not exist" in result.skipped[0].reason

    def test_load_folder_skips_symlinks_and_oversized_files(
        self, loader: WazuhXmlLoader, prov: Provenance, tmp_path: Path
    ) -> None:
        good = rule_xml('<rule id="1" level="4"><match>a</match></rule>')
        (tmp_path / "good.xml").write_text(good)
        (tmp_path / "big.xml").write_text(good + " " * (loader.MAX_BYTES + 1))
        outside = tmp_path.parent / f"{tmp_path.name}-outside.xml"
        outside.write_text(good.replace('id="1"', 'id="2"'))
        os.symlink(outside, tmp_path / "link.xml")
        result = LoaderRegistry().load_dir(tmp_path, prov, fmt=RuleFormat.WAZUH_XML)
        assert [r.local_id for r in result.rules] == ["1"]
        text = " ".join(s.reason for s in result.skipped)
        assert "larger than" in text and "symbolic" in text


# ---- levels and basic tags ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("level", "expected"),
    [
        (1, "info"),
        (3, "info"),
        (4, "low"),
        (6, "low"),
        (7, "medium"),
        (9, "medium"),
        (10, "high"),
        (12, "high"),
        (13, "critical"),
        (15, "critical"),
    ],
)
def test_level_mapping(loader: WazuhXmlLoader, prov: Provenance, level: int, expected: str) -> None:
    rule = only_rule(loader, prov, "<match>x</match>", f'id="1" level="{level}"')
    assert rule.level.name.lower() == expected


@pytest.mark.parametrize(("level", "word"), [("0", "silencing"), ("16", "outside"), ("-1", "outside")])
def test_level_zero_and_out_of_range_are_skipped(
    loader: WazuhXmlLoader, prov: Provenance, level: str, word: str
) -> None:
    assert word in skip_reason(loader, prov, "<match>x</match>", f'id="1" level="{level}"')


@pytest.mark.parametrize(
    "attrs",
    [
        'id="1"',
        'id="1" level="high"',
        'id="1" level=""',
        'level="5"',
        'id="abc" level="5"',
        'id="12345678901" level="5"',
        'id="" level="5"',
    ],
)
def test_bad_id_or_level_is_skipped(loader: WazuhXmlLoader, prov: Provenance, attrs: str) -> None:
    result = parse(loader, prov, rule_xml(f"<rule {attrs}><match>x</match></rule>"))
    assert not result.rules and len(result.skipped) == 1


def test_description_title_and_missing_description(loader: WazuhXmlLoader, prov: Provenance) -> None:
    rule = only_rule(loader, prov, "<match>x</match><description>Hello there</description>")
    assert rule.title == "Hello there" and rule.description == "Hello there"
    assert only_rule(loader, prov, "<match>x</match>").title == "Wazuh rule 100"


def test_very_long_description_is_cut_not_rejected(loader: WazuhXmlLoader, prov: Provenance) -> None:
    rule = only_rule(loader, prov, f"<match>x</match><description>{'d' * 9000}</description>")
    assert len(rule.title) == 300 and len(rule.description) == 4000


def test_logsource_table_and_default(loader: WazuhXmlLoader, prov: Provenance) -> None:
    sudo = parse(loader, prov, rule_xml('<rule id="1" level="4"><match>x</match></rule>', group="syslog,sudo,"))
    assert sudo.rules[0].logsource.service == "sudo"
    odd = parse(loader, prov, rule_xml('<rule id="1" level="4"><match>x</match></rule>', group="mystery,"))
    assert (odd.rules[0].logsource.product, odd.rules[0].logsource.service) == ("linux", "syslog")
    ssh = parse(loader, prov, rule_xml('<rule id="1" level="4"><match>x</match></rule>', group="syslog,sshd,"))
    assert ssh.rules[0].logsource.service == "sshd"  # the specific group beats the catch-all one


def test_rules_outside_any_group_are_read(loader: WazuhXmlLoader, prov: Provenance) -> None:
    result = parse(loader, prov, '<rule id="1" level="4"><match>x</match></rule>')
    assert [r.local_id for r in result.rules] == ["1"]


def test_xml_declaration_and_several_root_groups(loader: WazuhXmlLoader, prov: Provenance) -> None:
    text = (
        '<?xml version="1.0" encoding="UTF-8"?>\n<!-- c -->'
        + rule_xml('<rule id="1" level="4"><match>a</match></rule>')
        + rule_xml('<rule id="2" level="4"><match>b</match></rule>', group="web,")
    )
    assert [r.local_id for r in parse(loader, prov, text).rules] == ["1", "2"]


# ---- field tags --------------------------------------------------------------------------------


def test_field_taxonomy(loader: WazuhXmlLoader, prov: Provenance) -> None:
    body = (
        "<srcip>10.0.0.0/8</srcip><dstip>192.168.1.5</dstip><user>root|admin</user>"
        "<program_name>^sshd</program_name><url>/admin</url><status>^5</status><protocol>GET</protocol>"
        "<action>denied</action><match>boom</match>"
    )
    detection = only_rule(loader, prov, body).detection
    flat = {
        key: values
        for selection in detection.values()
        if isinstance(selection, dict)
        for key, values in selection.items()
    }
    assert flat["src_ip|cidr"] == ["10.0.0.0/8"]
    assert flat["dst_ip"] == ["192.168.1.5"]
    assert flat["user|contains"] == ["root", "admin"]
    assert flat["program|startswith"] == ["sshd"]
    assert flat["url|contains"] == ["/admin"]
    assert flat["status|startswith"] == ["5"]
    assert flat["protocol|contains"] == ["GET"]
    assert flat["action|contains"] == ["denied"]
    assert flat["message|contains"] == ["boom"]


def test_field_tag_names_pass_through(loader: WazuhXmlLoader, prov: Provenance) -> None:
    rule = only_rule(loader, prov, '<field name="audit.exe">/usr/bin/su</field><field name="dstuser">^root$</field>')
    flat = {k: v for sel in rule.detection.values() if isinstance(sel, dict) for k, v in sel.items()}
    assert flat["audit.exe|contains"] == ["/usr/bin/su"]
    assert flat["dstuser"] == ["root"]  # anchored at both ends is an exact match


def test_mixed_modifiers_in_one_tag_become_an_or_group(loader: WazuhXmlLoader, prov: Provenance) -> None:
    rule = only_rule(loader, prov, "<match>^start|middle|end$</match>")
    assert rule.detection["condition"].startswith("(") and rule.detection["condition"].count(" or ") == 2
    assert sorted(k for sel in rule.detection.values() if isinstance(sel, dict) for k in sel) == [
        "message|contains",
        "message|endswith",
        "message|startswith",
    ]


def test_match_with_sigma_wildcards_matches_literally(loader: WazuhXmlLoader, prov: Provenance) -> None:
    rule = only_rule(loader, prov, "<match>a*b?c\\d</match>")
    assert rule.detection["r100_0"]["message|contains"] == ["a\\*b\\?c\\\\d"]


def test_variables_are_substituted(loader: WazuhXmlLoader, prov: Provenance) -> None:
    text = '<var name="bad">evil|worse</var>' + rule_xml('<rule id="1" level="4"><match>$bad</match></rule>')
    rule = parse(loader, prov, text).rules[0]
    assert rule.detection["r1_0"] == {"message|contains": ["evil", "worse"]}
    unknown = only_rule(loader, prov, "<match>cost $5</match>")
    assert unknown.detection["r100_0"]["message|contains"] == ["cost $5"]


def test_info_link_only_with_http_scheme(loader: WazuhXmlLoader, prov: Provenance) -> None:
    body = '<match>x</match><info type="link">javascript:alert(1)</info><info type="text">https://x.example</info>'
    assert only_rule(loader, prov, body).references == []


def test_mitre_and_groups_become_tags_without_duplicates(loader: WazuhXmlLoader, prov: Provenance) -> None:
    body = "<match>x</match><mitre><id>T1110</id><id>T1110</id></mitre><group>sshd,extra,,</group>"
    rule = only_rule(loader, prov, body)
    assert rule.attack == ["T1110"]
    assert rule.tags.count("sshd") == 1 and "extra" in rule.tags and "attack.t1110" in rule.tags


# ---- correlation -------------------------------------------------------------------------------


def freq(extra: str, attrs: str = 'frequency="5" timeframe="60"') -> str:
    return rule_xml(
        '<rule id="1" level="4"><match>fail</match></rule>',
        f'<rule id="2" level="10" {attrs}><if_matched_sid>1</if_matched_sid>{extra}</rule>',
    )


@pytest.mark.parametrize(
    ("extra", "group_by"),
    [
        ("", []),
        ("<same_source_ip/>", ["src_ip"]),
        ("<same_user/>", ["user"]),
        ("<same_source_ip/><same_user/>", ["src_ip", "user"]),
        ("<same_source_ip/><same_source_ip/>", ["src_ip"]),
        ("<same_id/>", ["id"]),
        ("<same_field>dstuser</same_field>", ["dstuser"]),
    ],
)
def test_same_tags_set_group_by(loader: WazuhXmlLoader, prov: Provenance, extra: str, group_by: list[str]) -> None:
    rule = by_local_id(parse(loader, prov, freq(extra)))["2"]
    assert rule.correlation is not None and rule.correlation.group_by == group_by


def test_frequency_rule_with_own_conditions_and_a_matched_parent_is_skipped(
    loader: WazuhXmlLoader, prov: Provenance
) -> None:
    # The parent describes the counted events, the own <match> the triggering one; one selection cannot hold both.
    result = parse(loader, prov, freq("<match>again</match>"))
    assert "2" not in by_local_id(result)
    assert "separate trigger" in reasons(result)["wazuh:2"]


def test_frequency_rule_with_an_if_sid_and_a_matched_parent_is_skipped(
    loader: WazuhXmlLoader, prov: Provenance
) -> None:
    xml = rule_xml(
        '<rule id="1" level="4"><match>fail</match></rule>',
        '<rule id="2" level="4"><match>other</match></rule>',
        '<rule id="3" level="10" frequency="5" timeframe="60">'
        "<if_sid>2</if_sid><if_matched_sid>1</if_matched_sid></rule>",
    )
    assert "separate trigger" in reasons(parse(loader, prov, xml))["wazuh:3"]


def test_frequency_rule_without_a_matched_parent_counts_its_own_matches(
    loader: WazuhXmlLoader, prov: Provenance
) -> None:
    xml = rule_xml('<rule id="2" level="10" frequency="5" timeframe="60"><match>again</match><same_user/></rule>')
    rule = by_local_id(parse(loader, prov, xml))["2"]
    assert rule.detection["r2_0"] == {"message|contains": ["again"]}
    assert rule.correlation is not None and rule.correlation.group_by == ["user"]


def test_frequency_over_if_matched_group(loader: WazuhXmlLoader, prov: Provenance) -> None:
    xml = rule_xml(
        '<rule id="1" level="4"><match>fail</match><group>authentication_failed,</group></rule>',
        '<rule id="2" level="10" frequency="5" timeframe="60">'
        "<if_matched_group>authentication_failed</if_matched_group>"
        "<same_source_ip/></rule>",
    )
    assert "2" in by_local_id(parse(loader, prov, xml))


@pytest.mark.parametrize(
    ("attrs", "word"),
    [
        ('frequency="5"', "timeframe"),
        ('frequency="x" timeframe="60"', "numeric"),
        ('frequency="0" timeframe="60"', "not valid"),
        ('frequency="5" timeframe="0"', "not valid"),
        ('frequency="5" timeframe="99999999"', "not valid"),
        ('frequency="-3" timeframe="60"', "not valid"),
        ('frequency="" timeframe=""', "numeric"),
    ],
)
def test_bad_frequency_attributes_are_skipped(loader: WazuhXmlLoader, prov: Provenance, attrs: str, word: str) -> None:
    result = parse(loader, prov, freq("", attrs))
    assert "2" not in by_local_id(result)
    assert word in reasons(result)["wazuh:2"]


def test_unsupported_same_tag_skips_the_rule(loader: WazuhXmlLoader, prov: Provenance) -> None:
    result = parse(loader, prov, freq("<not_same_source_ip/>"))
    assert "not_same_source_ip" in reasons(result)["wazuh:2"]


def test_if_matched_without_frequency_is_skipped(loader: WazuhXmlLoader, prov: Provenance) -> None:
    xml = rule_xml(
        '<rule id="1" level="4"><match>a</match></rule>',
        '<rule id="2" level="6"><if_matched_sid>1</if_matched_sid></rule>',
    )
    assert "without frequency" in reasons(parse(loader, prov, xml))["wazuh:2"]


def test_frequency_rule_cannot_be_a_parent(loader: WazuhXmlLoader, prov: Provenance) -> None:
    xml = freq("").replace("</group>", '<rule id="3" level="9"><if_sid>2</if_sid><match>z</match></rule></group>')
    assert "frequency rule" in reasons(parse(loader, prov, xml))["wazuh:3"]


# ---- parents -----------------------------------------------------------------------------------


def test_if_group_resolves_to_rules_in_that_group(loader: WazuhXmlLoader, prov: Provenance) -> None:
    xml = rule_xml(
        '<rule id="1" level="0"><match>a</match><group>marker,</group></rule>',
        '<rule id="2" level="0"><match>b</match><group>marker,</group></rule>',
        '<rule id="3" level="5"><if_group>marker</if_group><match>c</match></rule>',
    )
    rule = by_local_id(parse(loader, prov, xml))["3"]
    assert " or " in rule.detection["condition"] and {"r1_0", "r2_0", "r3_0"} <= set(rule.detection)


def test_parent_without_conditions_adds_nothing(loader: WazuhXmlLoader, prov: Provenance) -> None:
    xml = rule_xml(
        '<rule id="1" level="0"><decoded_as>web-accesslog</decoded_as></rule>',
        '<rule id="2" level="0"><match>b</match></rule>',
        '<rule id="3" level="5"><if_sid>1,2</if_sid><match>c</match></rule>',
    )
    # One parent matches everything, so the parents together add no restriction.
    assert by_local_id(parse(loader, prov, xml))["3"].detection["condition"] == "r3_0"


def test_chain_of_parents_merges_conditions(loader: WazuhXmlLoader, prov: Provenance) -> None:
    xml = rule_xml(
        '<rule id="1" level="0"><match>a</match></rule>',
        '<rule id="2" level="0"><if_sid>1</if_sid><match>b</match></rule>',
        '<rule id="3" level="5"><if_sid>2</if_sid><match>c</match></rule>',
    )
    detection = by_local_id(parse(loader, prov, xml))["3"].detection
    assert {"r1_0", "r2_0", "r3_0"} <= set(detection)
    assert detection["condition"] == "(r3_0) and ((r2_0) and (r1_0))"


@pytest.mark.parametrize(
    ("rules", "word"),
    [
        ('<rule id="1" level="5"><if_sid>999</if_sid><match>a</match></rule>', "999"),
        ('<rule id="1" level="5"><if_group>ghost</if_group><match>a</match></rule>', "ghost"),
        ('<rule id="1" level="5"><if_sid>1</if_sid><match>a</match></rule>', "loops"),
        (
            '<rule id="1" level="5"><if_sid>2</if_sid><match>a</match></rule>'
            '<rule id="2" level="5"><if_sid>1</if_sid><match>b</match></rule>',
            "loops",
        ),
        ('<rule id="1" level="5"><if_sid>x,, ,</if_sid><match>a</match></rule>', "parent rule x"),
    ],
)
def test_unresolved_or_looping_parents_skip_the_rule(
    loader: WazuhXmlLoader, prov: Provenance, rules: str, word: str
) -> None:
    result = parse(loader, prov, rule_xml(rules))
    assert "1" not in by_local_id(result)
    assert word in reasons(result)["wazuh:1"]


def test_deep_chain_and_diamond_blowup_do_not_hang_or_crash(loader: WazuhXmlLoader, prov: Provenance) -> None:
    rules = ['<rule id="1" level="0"><match>seed</match></rule>', '<rule id="2" level="0"><match>seed2</match></rule>']
    for i in range(3, 80):
        rules.append(f'<rule id="{i}" level="4"><if_sid>{i - 1},{i - 2}</if_sid><match>m{i}</match></rule>')
    result = parse(loader, prov, rule_xml(*rules))
    loaded = by_local_id(result)
    assert "3" in loaded and "79" not in loaded
    assert any("deep" in s.reason or "too large" in s.reason for s in result.skipped)


def test_long_linear_chain_is_refused_not_a_recursion_error(loader: WazuhXmlLoader, prov: Provenance) -> None:
    rules = ['<rule id="1" level="0"><match>seed</match></rule>']
    rules += [f'<rule id="{i}" level="4"><if_sid>{i - 1}</if_sid><match>m</match></rule>' for i in range(2, 3000)]
    result = parse(loader, prov, rule_xml(*rules))
    assert "2999" not in by_local_id(result) and "3" in by_local_id(result)


def test_long_chain_listed_children_first_is_refused_not_a_recursion_error(
    loader: WazuhXmlLoader, prov: Provenance
) -> None:
    rules = [f'<rule id="{i}" level="4"><if_sid>{i - 1}</if_sid><match>m</match></rule>' for i in range(3000, 1, -1)]
    rules.append('<rule id="1" level="0"><match>seed</match></rule>')
    result = parse(loader, prov, rule_xml(*rules))
    assert "3000" not in by_local_id(result) and "2" in by_local_id(result)


def test_parent_that_cannot_run_blocks_the_child_with_its_reason(loader: WazuhXmlLoader, prov: Provenance) -> None:
    xml = rule_xml(
        '<rule id="1" level="0"><list field="srcip">lists/bad</list></rule>',
        '<rule id="2" level="5"><if_sid>1</if_sid><match>c</match></rule>',
    )
    result = parse(loader, prov, xml)
    assert "cannot run" in reasons(result)["wazuh:2"] and "<list>" in reasons(result)["wazuh:2"]


# ---- things GVA cannot evaluate ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "word"),
    [
        ("<decoded_as>web-accesslog</decoded_as>", "decoder output only"),
        ("<decoded_as>puppet-master</decoded_as><match>failed</match>", "puppet-master"),
        ("", "decoder output only"),
        ("<description>only text</description>", "decoder output only"),
        ("<hostname>web1</hostname><match>a</match>", "<hostname>"),
        ("<location>/var/log/x</location>", "<location>"),
        ("<dstport>22</dstport>", "<dstport>"),
        ("<check_diff/>", "<check_diff>"),
        ("<if_fts/><match>a</match>", "<if_fts>"),
        ("<list field='srcip'>x</list>", "<list>"),
        ("<match>!bad</match>", "negated"),
        ('<field name="a" negate="yes">b</field>', "negated"),
        ("<srcip>!10.0.0.1</srcip>", "negated"),
        ("<srcip>1.1.1.1,2.2.2.2</srcip>", "list"),
        ("<srcip></srcip>", "list"),
        ("<match></match>", "empty pattern"),
        ("<match>   </match>", "empty pattern"),
        ("<match>a||b</match>", "empty alternative"),
        ("<match>|a</match>", "empty alternative"),
        ("<match>^$</match>", "empty alternative"),
        ("<regex>\\z</regex>", "unknown escape"),
        ("<regex>abc\\</regex>", "lone backslash"),
        ("<regex>+abc</regex>", "quantifier"),
        ('<regex type="weird">a</regex>', "unknown pattern type"),
        ('<regex type="pcre2">(?=a)b</regex>', "RE2"),
        ('<regex type="pcre2">(a)\\1</regex>', "RE2"),
        ('<regex type="pcre2">(unclosed</regex>', "invalid regular expression"),
        ('<field name="bad name!">x</field>', "not usable"),
        ('<field name="">x</field>', "not usable"),
        ("<match>" + "a" * 2001 + "</match>", "2000"),
        ("<match>" + "|".join(["a"] * 201) + "</match>", "200 alternatives"),
    ],
)
def test_unsupported_input_is_skipped_with_a_reason(
    loader: WazuhXmlLoader, prov: Provenance, body: str, word: str
) -> None:
    assert word in skip_reason(loader, prov, body)


def test_pcre2_pattern_is_passed_to_re(loader: WazuhXmlLoader, prov: Provenance) -> None:
    rule = only_rule(loader, prov, '<regex type="pcre2">(?i)fail(ed|ure)\\s+for</regex>')
    assert rule.detection["r100_0"] == {"message|re": ["(?i)fail(ed|ure)\\s+for"]}


def test_osregex_translation(loader: WazuhXmlLoader, prov: Provenance) -> None:
    rule = only_rule(loader, prov, "<regex>^Failed \\w+ for \\S+ from (\\d+\\.\\d+)\\p$</regex>")
    pattern = rule.detection["r100_0"]["message|re"][0]
    assert pattern.startswith("^Failed [A-Za-z0-9@_-]+ for [^ \\t]+ from \\(")
    assert pattern.endswith("\\)[()*+,.:;<=>?\\[\\]!\"'#$%&|{}-]$")
    assert "[0-9]+.[0-9]+" in pattern


def test_osregex_plain_alternatives_use_cheap_modifiers(loader: WazuhXmlLoader, prov: Provenance) -> None:
    rule = only_rule(loader, prov, "<regex>^root$|admin</regex>")
    flat = {k: v for sel in rule.detection.values() if isinstance(sel, dict) for k, v in sel.items()}
    assert flat == {"message": ["root"], "message|contains": ["admin"]}


def test_osregex_literal_specials_are_escaped() -> None:
    # Literal text next to a real regex piece must be escaped so it cannot change what the pattern means.
    kind, value = OsPattern.alternatives("\\w+.(x)", "osregex")[0]
    assert kind == "re" and value == "[A-Za-z0-9@_-]+\\.\\(x\\)"


def test_escaped_pipe_is_not_an_alternative_in_osregex() -> None:
    assert OsPattern.alternatives("a\\|b", "osregex") == [("contains", "a|b")]


def test_osmatch_treats_regex_characters_as_text() -> None:
    assert OsPattern.alternatives("a+b(c)", "osmatch") == [("contains", "a+b(c)")]
    assert OsPattern.alternatives("^a$", "osmatch") == [("", "a")]
    assert OsPattern.alternatives("^a|b$", "osmatch") == [("startswith", "a"), ("endswith", "b")]


def test_dollar_in_the_middle_is_literal() -> None:
    assert OsPattern.alternatives("a$b", "osmatch") == [("contains", "a$b")]


# ---- hostile and absurd input ------------------------------------------------------------------

BILLION_LAUGHS = (
    '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;">]>'
    '<group name="a"><rule id="1" level="5"><match>&lol2;</match></rule></group>'
)
EXTERNAL_ENTITY = (
    '<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
    '<group name="a"><rule id="1" level="5"><match>&xxe;</match></rule></group>'
)


@pytest.mark.parametrize(
    "text", [BILLION_LAUGHS, EXTERNAL_ENTITY, BILLION_LAUGHS.lower(), "<!doctype x>" + rule_xml("")]
)
def test_entities_and_dtds_are_refused(loader: WazuhXmlLoader, prov: Provenance, text: str) -> None:
    result = parse(loader, prov, text)
    assert not result.rules
    assert "DTD" in result.skipped[0].reason


def test_entity_reference_without_declaration_is_just_bad_xml(loader: WazuhXmlLoader, prov: Provenance) -> None:
    result = parse(loader, prov, rule_xml('<rule id="1" level="5"><match>&nope;</match></rule>'))
    assert not result.rules and "not readable XML" in result.skipped[0].reason


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   ",
        "\x00\x01\x02",
        "<",
        "<<<>>>",
        "<group",
        "<group></group",
        "not xml at all",
        "</group>",
        "{}",
        "[]",
        "<group>" * 5000,
        "<rule/>",
        "<group><rule/></group>",
        "<group><rule id='1'/></group>",
        "﻿<group/>",
        '<group name="‮">' + '<rule id="1" level="5"><match>\u0000</match></rule></group>',
        "x" * 100_000,
    ],
)
def test_garbage_never_raises(loader: WazuhXmlLoader, prov: Provenance, text: str) -> None:
    result = parse(loader, prov, text)
    assert isinstance(result, LoadResult)
    assert not result.rules or all(r.id.startswith("wazuh:") for r in result.rules)


def test_deeply_nested_xml_does_not_crash(loader: WazuhXmlLoader, prov: Provenance) -> None:
    text = "<group>" * 3000 + "</group>" * 3000
    assert isinstance(parse(loader, prov, text), LoadResult)


def test_unicode_patterns_survive(loader: WazuhXmlLoader, prov: Provenance) -> None:
    rule = only_rule(loader, prov, "<match>ошибка входа|ログイン失敗</match>")
    assert rule.detection["r100_0"]["message|contains"] == ["ошибка входа", "ログイン失敗"]


def test_script_and_sql_in_values_stay_data(loader: WazuhXmlLoader, prov: Provenance) -> None:
    payload = "'; DROP TABLE events; --"
    rule = only_rule(loader, prov, f"<match>{payload}</match>")
    assert rule.detection["r100_0"] == {"message|contains": [payload]}


def test_many_rules_in_one_file(loader: WazuhXmlLoader, prov: Provenance) -> None:
    rules = [f'<rule id="{i}" level="5"><match>m{i}</match></rule>' for i in range(1, 2001)]
    assert len(parse(loader, prov, rule_xml(*rules)).rules) == 2000


def test_sniff(loader: WazuhXmlLoader) -> None:
    assert loader.sniff('<group name="x"><rule id="1" level="3"/></group>')
    assert not loader.sniff("<project><dependency/></project>")
    assert not loader.sniff("")


def test_format_and_suffixes(loader: WazuhXmlLoader) -> None:
    assert loader.format is RuleFormat.WAZUH_XML and loader.suffixes == (".xml",)


# ---- review fixes: RE2 safety, anchors, ids, IPs, chain depth ------------------------------------


@pytest.mark.parametrize("pattern", ["\\w++", "a**", "\\d+*", "\\s*+"])
def test_osregex_double_quantifiers_are_refused(pattern: str) -> None:
    with pytest.raises(_Unsupported, match="two quantifiers"):
        OsPattern.alternatives(pattern, "osregex")


@pytest.mark.parametrize("pattern", ["a{1,2000}", "a{1001}", "a++", "a?+", "a**", "(?>a)", "a{2}{2}", "\\Gx"])
def test_pcre2_patterns_re2_rejects_are_refused(loader: WazuhXmlLoader, prov: Provenance, pattern: str) -> None:
    body = f'<regex type="pcre2">{pattern}</regex>'
    assert "RE2" in skip_reason(loader, prov, body)


def test_pcre2_escaped_plus_before_a_quantifier_still_loads(loader: WazuhXmlLoader, prov: Provenance) -> None:
    rule = only_rule(loader, prov, '<regex type="pcre2">\\++x\\\\\\\\1</regex>')
    assert rule.detection["r100_0"]["message|re"] == ["\\++x\\\\\\\\1"]


def test_osregex_expansion_cannot_grow_past_the_limit(loader: WazuhXmlLoader, prov: Provenance) -> None:
    body = "<regex>" + "\\p" * 200 + "</regex>"  # each \p expands to a 31 character class
    assert "RE2" in skip_reason(loader, prov, body)


def test_escaped_backslash_before_a_dollar_still_anchors() -> None:
    assert OsPattern.alternatives("a\\\\$", "osregex") == [("endswith", "a\\\\")]
    assert OsPattern.alternatives("a\\$", "osregex") == [("contains", "a$")]


def test_literal_text_next_to_a_regex_piece_has_no_escaped_spaces() -> None:
    kind, value = OsPattern.alternatives("a b\\w+", "osregex")[0]
    assert kind == "re" and value == "a b[A-Za-z0-9@_-]+"


def test_skips_for_duplicate_and_unreadable_rules_use_the_namespaced_id(
    loader: WazuhXmlLoader, prov: Provenance
) -> None:
    one = rule_xml('<rule id="1" level="4"><match>a</match></rule>')
    two = rule_xml('<rule id="1" level="9"><match>b</match></rule>', '<rule id="7" level="x"><match>c</match></rule>')
    result = loader.parse_files([("a.xml", one), ("b.xml", two)], prov)
    assert {s.rule_id for s in result.skipped} == {"wazuh:1", "wazuh:7"}


@pytest.mark.parametrize("value", ["1.2.3.4/99", "foo/bar", "10.0.0.0/", "/8"])
def test_bad_cidr_is_refused_at_load(loader: WazuhXmlLoader, prov: Provenance, value: str) -> None:
    assert "IP range" in skip_reason(loader, prov, f"<srcip>{value}</srcip>")


def test_ip_wildcards_are_matched_as_written(loader: WazuhXmlLoader, prov: Provenance) -> None:
    rule = only_rule(loader, prov, "<srcip>1.2.3.*</srcip>")
    assert rule.detection["r100_0"] == {"src_ip": ["1.2.3.\\*"]}


def test_a_rule_that_ran_too_deep_from_one_entry_loads_from_a_shallower_one(
    loader: WazuhXmlLoader, prov: Provenance
) -> None:
    rules = ['<rule id="1" level="0"><match>seed</match></rule>']
    for i in range(2, 31):
        rules.append(f'<rule id="{i}" level="4"><if_sid>{i - 1}</if_sid><match>m{i}</match></rule>')
    rules.reverse()  # the deepest rule goes first, so its failed walk happens before the shallow ones are asked for
    loaded = by_local_id(parse(loader, prov, rule_xml(*rules)))
    assert "2" in loaded and "20" in loaded and "30" not in loaded


@pytest.mark.parametrize("name", ["sshd_rules.xml", "web_rules.xml"])
def test_every_fixture_rule_compiles(loader: WazuhXmlLoader, prov: Provenance, name: str) -> None:
    from tests.rules.loader_check import assert_compiles

    result = loader.load_file(FIXTURES / name, FIXTURES, prov)
    assert result.rules
    assert assert_compiles(result.rules) >= 1
