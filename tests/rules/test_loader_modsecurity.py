"""ModSecurityLoader: CRS-style SecRule lines mapped onto the web access log taxonomy, and what it refuses."""

from __future__ import annotations

from pathlib import Path

import pytest

from gva.core.evidence import Severity
from gva.rules.loaders.base import LoaderRegistry
from gva.rules.loaders.modsecurity import ModSecurityLoader
from gva.rules.model import Provenance, RuleFormat, RuleSpec

FIXTURES = Path(__file__).parents[1] / "fixtures" / "rules" / "modsecurity"
PROVENANCE = Provenance(
    source_id="crs",
    source_name="OWASP Core Rule Set",
    license="Apache-2.0",
    credit="OWASP CRS contributors",
    format=RuleFormat.MODSECURITY,
)


def rule(variables: str = "ARGS", operator: str = "@rx evil", actions: str = "id:1,msg:'m'") -> str:
    return f'SecRule {variables} "{operator}" "{actions}"'


def load(text: str):
    return ModSecurityLoader().parse(text, "crs.conf", PROVENANCE)


def one(*args: str) -> RuleSpec:
    result = load(rule(*args))
    assert result.skipped == [], result.skipped
    (spec,) = result.rules
    return spec


def selection(spec: RuleSpec):
    return spec.detection["selection"]


def skip_reason(text: str) -> str:
    result = load(text)
    assert result.rules == [], result.rules
    assert len(result.skipped) == 1, result.skipped
    return result.skipped[0].reason


class TestSampleFile:
    def load_sample(self):
        return ModSecurityLoader().load_file(FIXTURES / "crs_sample.conf", FIXTURES, PROVENANCE)

    def test_detections_load_and_configuration_lines_are_ignored(self):
        result = self.load_sample()
        assert sorted(r.local_id for r in result.rules) == ["911100", "913100", "942100"]
        assert len(result.skipped) == 1

    def test_scanner_user_agent_rule(self):
        spec = next(r for r in self.load_sample().rules if r.local_id == "913100")
        assert spec.id == "crs:913100" and spec.level is Severity.CRITICAL
        assert spec.title == "Found User-Agent associated with security scanner"
        assert spec.detection == {
            "selection": {"c-useragent|re": "(?i)(?:sqlmap|nikto|nessus)"},
            "condition": "selection",
        }
        assert spec.tags == ["application-multi", "attack-reputation-scanner", "paranoia-level/1", "OWASP_CRS"]
        assert spec.logsource.label() == "*/*/webserver" and spec.fieldmap is None
        assert spec.author == "OWASP CRS contributors" and spec.provenance.license == "Apache-2.0"

    def test_url_decoded_rule_uses_the_decoded_field_once(self):
        spec = next(r for r in self.load_sample().rules if r.local_id == "942100")
        assert spec.detection == {
            "selection": {"cs-uri-decoded|re": r"(?i:union\s+select)"},
            "condition": "selection",
        }
        assert spec.provenance.path == "crs_sample.conf"

    def test_negated_operator_becomes_a_negated_selection(self):
        spec = next(r for r in self.load_sample().rules if r.local_id == "911100")
        assert spec.detection == {
            "selection": {"cs-method": ["GET", "HEAD", "POST", "OPTIONS"]},
            "condition": "not selection",
        }

    def test_paranoia_gate_is_skipped_with_its_line_and_id(self):
        text = (FIXTURES / "crs_sample.conf").read_text()
        line = next(n for n, row in enumerate(text.splitlines(), start=1) if "913015" in row)
        (skipped,) = self.load_sample().skipped
        assert skipped.where == f"crs_sample.conf:{line}" and skipped.rule_id == "crs:913015"
        assert "control rule" in skipped.reason and skipped.stage == "map"

    def test_registry_and_sniffing(self):
        assert isinstance(LoaderRegistry().for_format(RuleFormat.MODSECURITY), ModSecurityLoader)
        assert ModSecurityLoader().sniff(rule()) and not ModSecurityLoader().sniff("server { listen 80; }")


class TestOperators:
    @pytest.mark.parametrize(
        ("variables", "operator", "expected"),
        [
            ("ARGS", "@contains union", {"cs-uri-query|contains": "union"}),
            ("REQUEST_FILENAME", "@beginsWith /admin", {"cs-uri-stem|startswith": "/admin"}),
            ("REQUEST_FILENAME", "@endsWith .php", {"cs-uri-stem|endswith": ".php"}),
            ("REQUEST_METHOD", "@streq GET", {"cs-method": "GET"}),
            ("REQUEST_METHOD", "@within GET POST", {"cs-method": ["GET", "POST"]}),
            ("ARGS", "@pm union select", {"cs-uri-query|contains": ["union", "select"]}),
            ("ARGS", "@RX ^a.*b$", {"cs-uri-query|re": "^a.*b$"}),
            ("ARGS", "select.+from", {"cs-uri-query|re": "select.+from"}),
            ("ARGS", "@rx    padded", {"cs-uri-query|re": "padded"}),
        ],
    )
    def test_mapping(self, variables, operator, expected):
        spec = one(variables, operator)
        assert selection(spec) == expected and spec.detection["condition"] == "selection"

    def test_sigma_special_characters_in_plain_operators_are_escaped(self):
        assert selection(one("ARGS", r"@contains a*b?c\d")) == {"cs-uri-query|contains": r"a\*b\?c\\d"}
        assert selection(one("ARGS", "@pm a*b x?y")) == {"cs-uri-query|contains": [r"a\*b", r"x\?y"]}

    def test_escaped_double_quote_in_the_operator(self):
        assert selection(one("ARGS", r"@rx a\"b")) == {"cs-uri-query|re": 'a"b'}

    def test_negation(self):
        spec = one("ARGS", "!@rx evil")
        assert spec.detection["condition"] == "not selection"
        assert one("ARGS", "! @rx evil").detection["condition"] == "not selection"

    def test_negation_over_several_fields_is_refused(self):
        assert "several variables" in skip_reason(rule("REQUEST_URI", "!@rx x"))

    @pytest.mark.parametrize(
        "operator",
        [
            "@pmFromFile data.txt",
            "@pmf data.txt",
            "@ipMatch 10.0.0.1",
            "@detectSQLi",
            "@detectXSS",
            "@gt 5",
            "@validateByteRange 1-255",
            "@eq 1",
            "@lt 2",
            "@geoLookup",
        ],
    )
    def test_operators_that_need_more_than_a_log_line(self, operator):
        assert "not supported" in skip_reason(rule(operator=operator))

    @pytest.mark.parametrize(
        ("operator", "fragment"),
        [("@rx", "no argument"), ("@pm   ", "no argument"), ("", "no argument"), ("@", "malformed")],
    )
    def test_missing_arguments(self, operator, fragment):
        assert fragment in skip_reason(rule(operator=operator))

    def test_macro_expansion_is_refused(self):
        assert "variable expansion" in skip_reason(rule(operator="@contains %{tx.blocked}"))
        assert "variable expansion" in skip_reason(rule(operator="@rx %{tx.pattern}"))

    def test_word_list_limit(self):
        assert "more than 5000" in skip_reason(rule(operator="@pm " + " ".join(["w"] * 5001)))
        assert len(selection(one("ARGS", "@pm " + " ".join(["w"] * 5000)))["cs-uri-query|contains"]) == 5000


class TestRequestTargetSemantics:
    @pytest.mark.parametrize(
        "operator",
        [
            "@beginsWith /admin",
            "@endsWith .php",
            "@streq /x",
            "@within /a /b",
            "@rx ^/admin",
            r"@rx \.php\?id=",
            "@rx a$",
            "@rx (?:^|/)a",
        ],
    )
    def test_anchored_matches_over_path_and_query_are_skipped(self, operator):
        assert "anchored" in skip_reason(rule("REQUEST_URI", operator))

    def test_unanchored_matches_still_look_at_both_halves(self):
        assert selection(one("REQUEST_URI", "@rx [^a]x")) == [{"cs-uri-stem|re": "[^a]x"}, {"cs-uri-query|re": "[^a]x"}]

    def test_parameter_names_are_not_mistaken_for_the_query_string(self):
        assert "no variable" in skip_reason(rule("ARGS_NAMES", "@rx x"))
        assert "no variable" in skip_reason(rule("ARGS_GET_NAMES", "@rx x"))

    def test_negation_with_a_dropped_variable_is_skipped(self):
        assert "negated" in skip_reason(rule("ARGS|REQUEST_HEADERS:Referer", "!@rx x"))

    def test_negation_over_one_known_variable_still_loads(self):
        assert one("ARGS", "!@rx x").detection["condition"] == "not selection"


class TestVariables:
    def test_request_uri_looks_at_path_and_query(self):
        assert selection(one("REQUEST_URI", "@rx x")) == [{"cs-uri-stem|re": "x"}, {"cs-uri-query|re": "x"}]

    def test_variables_that_share_a_field_collapse(self):
        assert selection(one("REQUEST_FILENAME|REQUEST_BASENAME", "@rx x")) == {"cs-uri-stem|re": "x"}
        assert selection(one("ARGS|ARGS_NAMES|ARGS_GET|QUERY_STRING", "@rx x")) == {"cs-uri-query|re": "x"}

    @pytest.mark.parametrize(
        "variable", ["REQUEST_HEADERS:User-Agent", "request_headers:user-agent", "Request_Headers:USER-AGENT"]
    )
    def test_user_agent_header_in_any_case(self, variable):
        assert selection(one(variable, "@rx x")) == {"c-useragent|re": "x"}

    def test_variables_a_web_log_cannot_supply_are_dropped_and_noted(self):
        spec = one("ARGS|REQUEST_COOKIES|REQUEST_BODY|XML:/*|ARGS:id", "@rx x")
        assert selection(spec) == {"cs-uri-query|re": "x"}
        assert "not checked: REQUEST_COOKIES, REQUEST_BODY, XML:/*, ARGS:id" in spec.description

    @pytest.mark.parametrize(
        "variables",
        [
            "REQUEST_HEADERS:Referer",
            "REQUEST_HEADERS",
            "REQUEST_BODY",
            "TX:foo",
            "ARGS:id",
            "XML:/*",
            "FILES|COOKIES",
            "|",
        ],
    )
    def test_rules_with_nothing_a_log_carries_are_skipped(self, variables):
        assert "no variable" in skip_reason(rule(variables))

    @pytest.mark.parametrize("variables", ["&ARGS", "ARGS|!ARGS:id", "!ARGS", "&REQUEST_HEADERS:User-Agent"])
    def test_exclusions_and_counts_are_refused(self, variables):
        assert "exclusion or count" in skip_reason(rule(variables))

    def test_description_has_no_note_when_everything_was_checked(self):
        assert "not checked" not in one("ARGS", "@rx x").description


class TestTransformations:
    def test_lowercase_makes_a_regex_case_insensitive_once(self):
        assert selection(one("ARGS", "@rx evil", "id:1,msg:'m',t:none,t:lowercase")) == {"cs-uri-query|re": "(?i)evil"}
        assert selection(one("ARGS", "@rx (?i)evil", "id:1,msg:'m',t:lowercase")) == {"cs-uri-query|re": "(?i)evil"}

    def test_lowercase_leaves_plain_operators_alone(self):
        assert selection(one("ARGS", "@contains Evil", "id:1,msg:'m',t:lowercase")) == {"cs-uri-query|contains": "Evil"}

    def test_none_resets_the_list(self):
        assert selection(one("ARGS", "@rx x", "id:1,msg:'m',t:lowercase,t:none")) == {"cs-uri-query|re": "x"}
        assert selection(one("ARGS", "@rx x", "id:1,msg:'m',t:urlDecodeUni,t:none")) == {"cs-uri-query|re": "x"}

    @pytest.mark.parametrize("name", ["urlDecode", "urlDecodeUni", "URLDECODE"])
    def test_url_decoding_targets_the_decoded_field(self, name):
        actions = f"id:1,msg:'m',t:none,t:{name}"
        assert selection(one("ARGS", "@rx x", actions)) == {"cs-uri-decoded|re": "x"}
        assert selection(one("REQUEST_URI", "@rx x", actions)) == {"cs-uri-decoded|re": "x"}

    def test_url_decoding_does_not_touch_method_or_user_agent(self):
        agent = one("REQUEST_HEADERS:User-Agent", "@rx x", "id:1,msg:'m',t:urlDecode")
        assert selection(agent) == {"c-useragent|re": "x"}
        assert selection(one("REQUEST_METHOD", "@streq GET", "id:1,msg:'m',t:urlDecode")) == {"cs-method": "GET"}

    @pytest.mark.parametrize(
        "name",
        ["htmlEntityDecode", "base64Decode", "removeNulls", "compressWhitespace", "jsDecode", "cmdLine"],
    )
    def test_other_transformations_are_refused(self, name):
        assert f"t:{name}" in skip_reason(rule(actions=f"id:1,msg:'m',t:none,t:{name}"))


class TestRegexSupport:
    @pytest.mark.parametrize(
        "pattern",
        [
            r"(?=a)b",
            r"(?!a)b",
            r"(?<=a)b",
            r"(?<!a)b",
            r"(a)\1",
            r"(?>a)",
            r"a++",
            r"a*+",
            r"a?+",
            r"\Gx",
            r"\Zx",
            r"(?R)",
            r"(?#c)a",
            r"(?|a|b)",
            r"(?P=n)",
            r"(?1)",
            r"\k<n>",
            r"(?(1)a|b)",
        ],
    )
    def test_constructs_re2_cannot_run_are_skipped(self, pattern):
        assert "RE2" in skip_reason(rule(operator=f"@rx {pattern}"))

    @pytest.mark.parametrize(
        "pattern",
        [
            r"(?i)a|b",
            r"[(?=]x",
            r"\(\?=x",
            r"a+?b",
            r"(?:x)",
            r"\\1",
            r"(?P<n>a)",
            r"[\d]+",
            r"[]a]",
            r"[^]=]",
            r"a\+\+",
            r"x{2,3}",
            r"(?s).",
            r"[[:alpha:]]+",
            r"(?i:union\s+select)",
        ],
    )
    def test_ordinary_constructs_load(self, pattern):
        assert selection(one("ARGS", f"@rx {pattern}")) == {"cs-uri-query|re": pattern}

    def test_length_limit(self):
        assert "longer than 4000" in skip_reason(rule(operator="@rx " + "a" * 4_001))
        assert selection(one("ARGS", "@rx " + "a" * 4_000))["cs-uri-query|re"] == "a" * 4_000

    @pytest.mark.parametrize(
        "pattern",
        [
            "a{1,2000}",
            "a{1001}",
            "a**",
            "a+*",
            "a*{2}",
            "a{2}{3}",
            "(",
            "(?<n>a)",
            "[b-a]",
            "(?-i)x",
        ],  # RE2 takes (?-i)x but Python's re, which pySigma uses, does not
    )
    def test_repeat_counts_nested_quantifiers_and_broken_regexes_are_skipped(self, pattern):
        assert "RE2" in skip_reason(rule(operator=f"@rx {pattern}"))

    @pytest.mark.parametrize("pattern", ["a{1000}", "a{0,1000}", "a*?", "a+?", "a??", "a{2,}?", r"\++", r"\*+"])
    def test_limits_that_still_load(self, pattern):
        assert selection(one("ARGS", f"@rx {pattern}")) == {"cs-uri-query|re": pattern}

    def test_lowercase_merges_into_an_existing_flag_group(self):
        spec = one("ARGS", "@rx (?s)a.b", "id:1,msg:'m',t:lowercase")
        assert selection(spec) == {"cs-uri-query|re": "(?is)a.b"}

    def test_lowercase_with_a_removing_flag_group_is_skipped(self):
        assert "flags" in skip_reason(rule(operator="@rx (?-s)a", actions="id:1,msg:'m',t:lowercase"))


class TestActions:
    def test_missing_id_or_msg(self):
        assert "no id" in skip_reason(rule(actions="msg:'m'"))
        assert "no id" in skip_reason(rule(actions="id:,msg:'m'"))
        assert "no id" in skip_reason('SecRule ARGS "@rx x"')
        assert "no msg" in skip_reason(rule(actions="id:5"))
        assert "no msg" in skip_reason(rule(actions="id:5,msg:"))

    def test_control_rules_are_skipped(self):
        assert "control rule" in skip_reason(rule(actions="id:5,msg:'m',ctl:ruleRemoveTargetById=1;ARGS:x"))

    @pytest.mark.parametrize(
        ("severity", "expected"),
        [
            ("severity:'EMERGENCY'", Severity.CRITICAL),
            ("severity:'CRITICAL'", Severity.CRITICAL),
            ("severity:'ERROR'", Severity.HIGH),
            ("severity:'WARNING'", Severity.MEDIUM),
            ("severity:'NOTICE'", Severity.LOW),
            ("severity:'INFO'", Severity.INFO),
            ("severity:'DEBUG'", Severity.INFO),
            ("severity:2", Severity.CRITICAL),
            ("severity:3", Severity.HIGH),
            ("severity:4", Severity.MEDIUM),
            ("severity:5", Severity.LOW),
            ("severity:7", Severity.INFO),
            ("severity:9", Severity.MEDIUM),
            ("severity:'weird'", Severity.MEDIUM),
            ("severity:", Severity.MEDIUM),
            ("phase:2", Severity.MEDIUM),
        ],
    )
    def test_severity(self, severity, expected):
        assert one("ARGS", "@rx x", f"id:1,msg:'m',{severity}").level is expected

    def test_msg_with_a_comma_and_an_escaped_quote(self):
        spec = one("ARGS", "@rx x", r"id:1,msg:'It\'s, fine',severity:'ERROR'")
        assert spec.title == "It's, fine" and spec.level is Severity.HIGH

    def test_non_numeric_ids_and_unicode_messages(self):
        spec = one("ARGS", "@rx x", "id:abc-1,msg:'Ünïcode ✓'")
        assert spec.local_id == "abc-1" and spec.id == "crs:abc-1" and spec.title == "Ünïcode ✓"

    def test_tags_are_capped(self):
        tags = ",".join(f"tag:'t{i}'" for i in range(100))
        assert len(one("ARGS", "@rx x", f"id:1,msg:'m',{tags}").tags) == 50

    def test_oversize_id_is_skipped_not_raised(self):
        result = load(rule(actions="id:" + "9" * 300 + ",msg:'m'"))
        assert result.rules == [] and result.skipped[0].stage == "map"


class TestChains:
    HEAD = (
        'SecRule REQUEST_METHOD "@streq POST" '
        "\"id:1001,phase:1,block,msg:'Login brute force',severity:'WARNING',chain\""
    )

    def test_every_link_must_match(self):
        text = self.HEAD + '\n    SecRule REQUEST_FILENAME "@beginsWith /wp-login.php" "t:none"'
        result = load(text)
        assert result.skipped == []
        (spec,) = result.rules
        assert spec.id == "crs:1001" and spec.level is Severity.MEDIUM
        assert spec.detection == {
            "link_1": {"cs-method": "POST"},
            "link_2": {"cs-uri-stem|startswith": "/wp-login.php"},
            "condition": "link_1 and link_2",
        }

    def test_each_link_has_its_own_transformations_and_negation(self):
        text = self.HEAD + '\nSecRule ARGS "!@contains ok" "t:none,t:urlDecode"'
        (spec,) = load(text).rules
        assert spec.detection["link_2"] == {"cs-uri-decoded|contains": "ok"}
        assert spec.detection["condition"] == "link_1 and not link_2"

    def test_three_links(self):
        text = self.HEAD + '\nSecRule ARGS "@rx a" "chain"\nSecRule REQUEST_HEADERS:User-Agent "@rx b" "t:none"'
        (spec,) = load(text).rules
        assert spec.detection["condition"] == "link_1 and link_2 and link_3"

    def test_one_unmappable_link_skips_the_whole_rule(self):
        text = self.HEAD + '\n    SecRule REQUEST_BODY "@rx evil" "t:none"'
        result = load(text)
        assert result.rules == []
        (skipped,) = result.skipped
        assert skipped.rule_id == "crs:1001" and skipped.where == "crs.conf:1" and "no variable" in skipped.reason

    def test_an_unreadable_link_spoils_its_chain_but_not_the_next_rule(self):
        text = "\n".join([self.HEAD, 'SecRule ARGS "@rx x" "t:none', rule(actions="id:1004,msg:'good'")])
        result = load(text)
        assert [r.local_id for r in result.rules] == ["1004"]
        (skipped,) = result.skipped
        assert skipped.rule_id == "crs:1001" and "unterminated" in skipped.reason

    def test_an_unreadable_middle_link_swallows_the_rest_of_the_chain(self):
        broken = 'SecRule ARGS "@rx x" "chain,t:none'
        tail = 'SecRule ARGS "@rx y" "t:none"'
        text = "\n".join([self.HEAD, broken, tail, rule(actions="id:1004,msg:'good'")])
        result = load(text)
        assert [r.local_id for r in result.rules] == ["1004"] and len(result.skipped) == 1

    def test_a_chain_that_never_ends(self):
        result = load(self.HEAD)
        assert result.rules == []
        (skipped,) = result.skipped
        assert "never ends" in skipped.reason and skipped.rule_id == "crs:1001"

    def test_a_very_long_open_chain_is_one_skip(self):
        text = self.HEAD + "\n" + "\n".join(['SecRule ARGS "@rx x" "chain"'] * 5000)
        result = load(text)
        assert result.rules == [] and len(result.skipped) == 1


class TestFileLayout:
    def test_continuations_with_leading_spaces_and_trailing_space_before_the_backslash(self):
        text = 'SecRule ARGS \\\n      "@rx evil" \\\n      "id:7,\\\n        msg:\'m\'"'
        assert selection(load(text).rules[0]) == {"cs-uri-query|re": "evil"}

    def test_lowercase_directive_tabs_and_crlf(self):
        text = 'secrule\tARGS\t"@rx x"\t"id:1,msg:\'m\'"\r\nSecRule ARGS "@rx y" "id:2,msg:\'m\'"\r\n'
        assert [r.local_id for r in load(text).rules] == ["1", "2"]

    def test_other_directives_and_comments_are_not_rules(self):
        text = "\n".join(
            [
                '# SecRule ARGS "@rx x" "id:1,msg:\'m\'"',
                'SecAction "id:2,pass"',
                'SecMarker "X"',
                "SecRuleEngine On",
                "SecRuleRemoveById 3",
                "SecRuleUpdateTargetById 4 ARGS",
                "",
                "   ",
                "Include other.conf",
            ]
        )
        result = load(text)
        assert result.rules == [] and result.skipped == []

    def test_empty_and_garbage_input(self):
        for text in ["", "\n\n", "\x00\xff\x00", "SecRule\x00ARGS", "{" * 1000, "\\\n" * 50]:
            result = load(text)
            assert result.rules == [] and result.skipped == []

    def test_many_rules(self):
        text = "\n".join(rule(actions=f"id:{i},msg:'m{i}'") for i in range(1000))
        assert len(load(text).rules) == 1000

    def test_duplicate_ids_load_as_given(self):
        assert len(load(rule() + "\n" + rule()).rules) == 2


class TestBrokenLines:
    @pytest.mark.parametrize(
        ("text", "fragment"),
        [
            ("SecRule ARGS", "variables and an operator"),
            ('SecRule ARGS "@rx x" "id:1,msg:\'m\'" extra', "more than three"),
            ('SecRule ARGS "@rx x', "unterminated"),
            ("SecRule ARGS '@rx x", "unterminated"),
            ('SecRule ARGS "@rx x" "id:1,msg:\'m', "unterminated"),
        ],
    )
    def test_malformed_directives_are_skipped_with_a_reason(self, text, fragment):
        assert fragment in skip_reason(text)

    def test_runaway_continuation_does_not_crash(self):
        result = load('SecRule ARGS "@rx x" \\\n' * 3)
        assert result.rules == [] and len(result.skipped) <= 1

    def test_a_huge_pattern_is_refused_quickly(self):
        assert "longer than" in skip_reason(rule(operator="@rx " + "(a|b)" * 40_000))

    def test_hostile_words_stay_plain_text(self):
        spec = one("ARGS", "@pm x|contains y*z", "id:1,msg:'a|b'")
        assert selection(spec) == {"cs-uri-query|contains": ["x|contains", r"y\*z"]}
        assert spec.title == "a|b"

    def test_a_good_rule_after_a_broken_one_still_loads(self):
        text = "\n".join(['SecRule ARGS "@rx x', rule(actions="id:9,msg:'ok'")])
        result = load(text)
        assert [r.local_id for r in result.rules] == ["9"] and len(result.skipped) == 1


def test_every_sample_rule_compiles():
    from tests.rules.loader_check import assert_compiles

    result = ModSecurityLoader().load_file(FIXTURES / "crs_sample.conf", FIXTURES, PROVENANCE)
    assert result.rules
    assert assert_compiles(result.rules) >= 1
