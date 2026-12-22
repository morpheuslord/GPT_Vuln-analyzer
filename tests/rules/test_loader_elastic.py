"""ElasticTomlLoader and the KQL subset behind it: good rules, skipped rules, and hostile queries."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

import pytest

from gva.core.evidence import Severity
from gva.rules.loaders.base import LoaderRegistry
from gva.rules.loaders.elastic import ElasticTomlLoader, KqlParser, KqlSigmaBuilder
from gva.rules.model import CorrelationType, Provenance, RuleFormat, RuleSkipped

FIXTURES = Path(__file__).parents[1] / "fixtures" / "rules" / "elastic"
PROVENANCE = Provenance(
    source_id="elastic",
    source_name="Elastic detection-rules",
    license="Elastic-2.0",
    credit="Elastic and contributors",
    format=RuleFormat.ELASTIC_TOML,
)


def toml_rule(
    query: str = 'event.action:"login"',
    index: str = '["logs-okta*"]',
    *,
    kind: str = "query",
    language: str = "kuery",
    rule_id: str | None = "r-1",
    severity: str | None = "high",
    risk: int | str | None = None,
    maturity: str = "production",
    window: str | None = None,
    extra: str = "",
) -> str:
    """A small Elastic rule file; ``None`` leaves a key out, ``extra`` is appended (tables go last)."""
    lines = [f'[metadata]\nmaturity = "{maturity}"\n', "[rule]", 'name = "Test rule"', f'type = "{kind}"']
    lines.append(f'language = "{language}"')
    lines.append(f"index = {index}")
    if rule_id is not None:
        lines.append(f'rule_id = "{rule_id}"')
    if severity is not None:
        lines.append(f'severity = "{severity}"')
    if risk is not None:
        lines.append(f"risk_score = {risk!r}" if isinstance(risk, int) else f"risk_score = '{risk}'")
    if window is not None:
        lines.append(f'from = "{window}"')
    lines.append(f"query = '''\n{query}\n'''")
    lines.append(extra)
    return "\n".join(lines)


def load(text: str):
    return ElasticTomlLoader().parse(text, "rule.toml", PROVENANCE)


def translate(query: str) -> dict:
    return KqlSigmaBuilder().build(KqlParser(query).parse())


def skip_reason(text: str) -> str:
    result = load(text)
    assert result.rules == [], result.rules
    assert len(result.skipped) == 1
    return result.skipped[0].reason


class TestGoodRules:
    def test_threshold_rule_becomes_event_count_correlation(self):
        result = ElasticTomlLoader().load_file(FIXTURES / "okta_account_lockouts.toml", FIXTURES, PROVENANCE)
        assert result.skipped == []
        (rule,) = result.rules
        assert rule.id == "elastic:e08ccd49-0380-4b2b-8d71-8000377d6e49"
        assert rule.local_id == "e08ccd49-0380-4b2b-8d71-8000377d6e49"
        assert rule.level is Severity.MEDIUM and rule.fieldmap == "ecs"
        assert rule.author == "Elastic, Austin Songer"
        assert rule.logsource.label() == "okta/okta/*"
        assert rule.detection == {
            "sel_1": {"data_stream.dataset": "okta.system"},
            "sel_2": {"event.action": "user.account.lock"},
            "condition": "sel_1 and sel_2",
        }
        corr = rule.correlation
        assert corr is not None and corr.type is CorrelationType.EVENT_COUNT
        assert corr.group_by == ["okta.actor.alternate_id"]
        assert corr.timespan_s == 180 * 60
        assert corr.bands == {"medium": 3}
        assert rule.attack == ["T1110", "T1110.001", "T1110.003"]
        assert {"attack.credential_access", "attack.t1110", "attack.t1110.003"} <= set(rule.tags)
        assert "Tactic: Credential Access" in rule.tags
        assert rule.status == "stable"
        reference = urlsplit(rule.references[0])
        assert reference.scheme == "https" and reference.hostname == "developer.okta.com"

    def test_query_rule_with_value_list_and_dataset_picked_logsource(self):
        result = ElasticTomlLoader().load_file(FIXTURES / "aws_cloudtrail_stopped.toml", FIXTURES, PROVENANCE)
        assert result.skipped == []
        (rule,) = result.rules
        assert rule.correlation is None
        assert rule.logsource.label() == "aws/cloudtrail/*"
        assert rule.level is Severity.HIGH and rule.attack == ["T1562"]
        assert rule.detection == {
            "sel_1": {"event.dataset": "aws.cloudtrail"},
            "sel_2": {"event.provider": "cloudtrail.amazonaws.com"},
            "sel_3": {"event.action": ["StopLogging", "DeleteTrail"]},
            "sel_4": {"event.outcome": "success"},
            "condition": "sel_1 and sel_2 and sel_3 and sel_4",
        }
        assert rule.falsepositives == ["Planned trail changes by cloud administrators."]

    def test_provenance_travels_with_the_rule(self):
        (rule,) = load(toml_rule()).rules
        assert rule.provenance.license == "Elastic-2.0"
        assert rule.provenance.source_id == "elastic"

    def test_long_titles_are_trimmed(self):
        text = toml_rule().replace('name = "Test rule"', 'name = "' + "n" * 500 + '"')
        (rule,) = load(text).rules
        assert len(rule.title) == 300

    def test_registry_loader_is_the_elastic_loader(self):
        assert isinstance(LoaderRegistry().for_format(RuleFormat.ELASTIC_TOML), ElasticTomlLoader)
        assert ElasticTomlLoader().sniff(toml_rule()) and not ElasticTomlLoader().sniff("a = 1")


class TestLevelAndStatus:
    @pytest.mark.parametrize(
        ("severity", "risk", "expected"),
        [
            ("low", None, Severity.LOW),
            ("critical", None, Severity.CRITICAL),
            (None, 21, Severity.LOW),
            (None, 47, Severity.MEDIUM),
            (None, 73, Severity.HIGH),
            (None, 99, Severity.CRITICAL),
            (None, None, Severity.MEDIUM),
            ("banana", None, Severity.MEDIUM),
            ("banana", 73, Severity.HIGH),
            (None, "high", Severity.MEDIUM),
        ],
    )
    def test_severity_then_risk_score(self, severity, risk, expected):
        (rule,) = load(toml_rule(severity=severity, risk=risk)).rules
        assert rule.level is expected

    def test_maturity_maps_to_status_and_deprecated_is_skipped(self):
        assert load(toml_rule(maturity="production")).rules[0].status == "stable"
        assert load(toml_rule(maturity="development")).rules[0].status == "experimental"
        assert "deprecated" in skip_reason(toml_rule(maturity="deprecated"))


class TestKqlTranslation:
    @pytest.mark.parametrize(
        ("query", "expected"),
        [
            ("process.name:cmd.exe", {"sel_1": {"process.name": "cmd.exe"}, "condition": "sel_1"}),
            ("event.code:4625", {"sel_1": {"event.code": 4625}, "condition": "sel_1"}),
            ('event.code:"4625"', {"sel_1": {"event.code": "4625"}, "condition": "sel_1"}),
            ("file.name:*.exe", {"sel_1": {"file.name": "*.exe"}, "condition": "sel_1"}),
            ("user.name:adm?n", {"sel_1": {"user.name": "adm?n"}, "condition": "sel_1"}),
            ('message:"a*b c"', {"sel_1": {"message": r"a\*b c"}, "condition": "sel_1"}),
            (r"message:a\*b", {"sel_1": {"message": r"a\*b"}, "condition": "sel_1"}),
            (r'file.path:"C:\\Windows"', {"sel_1": {"file.path": r"C:\\Windows"}, "condition": "sel_1"}),
            ("f:(a or b or c)", {"sel_1": {"f": ["a", "b", "c"]}, "condition": "sel_1"}),
            ("f:(a and b)", {"sel_1": {"f|all": ["a", "b"]}, "condition": "sel_1"}),
            ("f:a or f:b", {"sel_1": {"f": ["a", "b"]}, "condition": "sel_1"}),
            ("not user.name:root", {"sel_1": {"user.name": "root"}, "condition": "not sel_1"}),
            ("user.name:*", {"sel_1": {"user.name|exists": True}, "condition": "sel_1"}),
            ("not user.name:*", {"sel_1": {"user.name|exists": True}, "condition": "not sel_1"}),
            ("event.duration >= 10", {"sel_1": {"event.duration|gte": 10}, "condition": "sel_1"}),
            ("a<5.5", {"sel_1": {"a|lt": 5.5}, "condition": "sel_1"}),
            ("a > 1 and a <= 9", {"sel_1": {"a|gt": 1}, "sel_2": {"a|lte": 9}, "condition": "sel_1 and sel_2"}),
            ("a:x AND b:y", {"sel_1": {"a": "x"}, "sel_2": {"b": "y"}, "condition": "sel_1 and sel_2"}),
            ("a:x Or b:y", {"sel_1": {"a": "x"}, "sel_2": {"b": "y"}, "condition": "sel_1 or sel_2"}),
            (
                "(a:x or b:y) and not c:z",
                {
                    "sel_1": {"a": "x"},
                    "sel_2": {"b": "y"},
                    "sel_3": {"c": "z"},
                    "condition": "(sel_1 or sel_2) and not sel_3",
                },
            ),
            ("not (a:x or b:y)", {"sel_1": {"a": "x"}, "sel_2": {"b": "y"}, "condition": "not (sel_1 or sel_2)"}),
            ("f:(a or not b)", {"sel_1": {"f": "a"}, "sel_2": {"f": "b"}, "condition": "sel_1 or not sel_2"}),
            (
                "a:x or (b:y and c:z)",
                {
                    "sel_1": {"a": "x"},
                    "sel_2": {"b": "y"},
                    "sel_3": {"c": "z"},
                    "condition": "sel_1 or (sel_2 and sel_3)",
                },
            ),
            ("a:99999999999999999999999", {"sel_1": {"a": "99999999999999999999999"}, "condition": "sel_1"}),
        ],
    )
    def test_kql_to_sigma(self, query, expected):
        assert translate(query) == expected

    def test_notes_and_fields_that_look_like_keywords_are_fine(self):
        assert translate("notes:x or order:y")["condition"] == "sel_1 or sel_2"

    def test_datasets_are_collected_but_not_from_negated_tests(self):
        builder = KqlSigmaBuilder()
        builder.build(KqlParser("event.dataset:okta.system and not data_stream.dataset:other").parse())
        assert builder.datasets == ["okta.system"]


class TestKqlRefusals:
    @pytest.mark.parametrize(
        "query",
        [
            "just some free text",
            "hello",
            "a:",
            "a:(x",
            'a:"unterminated',
            "a:{ b:c }",
            '@timestamp > "2020-01-01"',
            "a >= b",
            "a:x)",
            "(a:x",
            "a|re:x",
            "a:x b:y",
            "",
            "   \n\t ",
            ":x",
            "and",
            "not",
            "a:x and",
        ],
    )
    def test_unsupported_or_broken_queries_raise_a_skip(self, query):
        with pytest.raises(RuleSkipped) as caught:
            translate(query)
        assert caught.value.stage == "parse" and caught.value.reason

    def test_depth_limit_for_parentheses_and_not(self):
        with pytest.raises(RuleSkipped, match="deeper"):
            translate("(" * 60 + "a:x" + ")" * 60)
        with pytest.raises(RuleSkipped, match="deeper"):
            translate("not " * 60 + "a:x")
        assert translate("(" * 40 + "a:x" + ")" * 40)["condition"] == "sel_1"

    def test_length_limit(self):
        with pytest.raises(RuleSkipped, match="longer than 20000"):
            translate(" or ".join(["a:x"] * 6000))
        assert translate("a:" + "x" * 19_000)["sel_1"]["a"] == "x" * 19_000

    def test_leaf_limit(self):
        many = " or ".join(f"f{i}:x" for i in range(201))
        with pytest.raises(RuleSkipped, match="more than 200"):
            translate(many)

    def test_hostile_values_stay_plain_text(self):
        # Sigma modifiers, escapes and newlines in a value are data, never structure.
        sigma = translate('a:"x|contains: y\\n*?\\\\"')
        assert list(sigma["sel_1"]) == ["a"]
        assert translate("a:x\x00y")["sel_1"] == {"a": "x\x00y"}


class TestIndexTable:
    @pytest.mark.parametrize(
        ("index", "label"),
        [
            ("logs-aws*", "aws/cloudtrail/*"),
            ("logs-aws.cloudtrail-*", "aws/cloudtrail/*"),
            ("logs-azure.signinlogs-*", "azure/signinlogs/*"),
            ("logs-azure.auditlogs-*", "azure/auditlogs/*"),
            ("logs-azure.activitylogs-*", "azure/activitylogs/*"),
            ("logs-gcp.audit-*", "gcp/gcp.audit/*"),
            ("logs-o365.audit-*", "m365/audit/*"),
            ("logs-okta*", "okta/okta/*"),
            ("logs-github.audit-*", "github/audit/*"),
            ("logs-system.auth-*", "linux/auth/*"),
            ("logs-system.syslog-*", "linux/syslog/*"),
            ("logs-windows.sysmon_operational-*", "windows/sysmon/*"),
            ("winlogbeat-*", "windows/*/*"),
            ("logs-network_traffic.dns-*", "*/*/dns"),
            ("logs-network_traffic.http-*", "*/*/webserver"),
            ("logs-network_traffic.*", "*/*/firewall"),
            ("packetbeat-*", "*/*/firewall"),
            ("logs-endpoint.events.process-*", "*/*/process_creation"),
        ],
    )
    def test_index_patterns_pick_a_logsource(self, index, label):
        (rule,) = load(toml_rule(index=f'["{index}"]')).rules
        assert rule.logsource.label() == label and rule.fieldmap == "ecs"

    @pytest.mark.parametrize("index", ["logs-network_traffic.flow-*", "packetbeat-*"])
    def test_network_indices_land_on_a_logsource_the_catalogue_knows(self, index):
        from gva.rules.fields import FieldCatalog

        (rule,) = load(toml_rule(index=f'["{index}"]')).rules
        assert FieldCatalog.load().resolve(rule.logsource) is not None

    def test_generic_index_uses_the_event_dataset(self):
        text = toml_rule(query="event.dataset:okta.system and user.name:x", index='["filebeat-*"]')
        assert load(text).rules[0].logsource.label() == "okta/okta/*"
        zeek = toml_rule(query="event.dataset:zeek.dns and dns.question.name:x", index='["filebeat-*"]')
        assert load(zeek).rules[0].logsource.label() == "zeek/dns/*"

    def test_generic_index_without_a_dataset_is_skipped(self):
        assert "no known log source" in skip_reason(toml_rule(index='["filebeat-*"]'))

    def test_generic_index_with_a_negated_dataset_is_skipped(self):
        text = toml_rule(query="not event.dataset:okta.system", index='["filebeat-*"]')
        assert "no known log source" in skip_reason(text)

    @pytest.mark.parametrize("index", ['["my-company-logs-*"]', "[]", '["logs-endpoint.alerts-*"]', '[""]'])
    def test_unknown_or_missing_indices_are_skipped(self, index):
        assert "no known log source" in skip_reason(toml_rule(index=index))

    def test_indices_spanning_two_sources_are_skipped(self):
        assert "several log sources" in skip_reason(toml_rule(index='["logs-okta*", "logs-aws*"]'))

    def test_a_known_index_beats_an_unknown_one(self):
        (rule,) = load(toml_rule(index='["logs-okta*", "something-else-*"]')).rules
        assert rule.logsource.label() == "okta/okta/*"


class TestSkippedTypes:
    @pytest.mark.parametrize(
        ("kind", "language", "fragment"),
        [
            ("eql", "eql", "EQL"),
            ("machine_learning", "kuery", "machine learning"),
            ("new_terms", "kuery", "new-terms"),
            ("esql", "esql", "ES|QL"),
            ("threat_match", "kuery", "indicator match"),
            ("saved_query", "kuery", "saved queries"),
            ("query", "eql", "only KQL"),
            ("query", "lucene", "only KQL"),
            ("something_new", "kuery", "not supported"),
        ],
    )
    def test_types_and_languages_that_need_an_engine(self, kind, language, fragment):
        assert fragment in skip_reason(toml_rule(kind=kind, language=language))

    def test_fixture_eql_file_is_skipped_with_its_rule_id(self):
        result = ElasticTomlLoader().load_file(FIXTURES / "eql_sequence.toml", FIXTURES, PROVENANCE)
        assert result.rules == []
        (skipped,) = result.skipped
        assert skipped.rule_id == "elastic:b7e2a04d-4f8a-4e12-8c9a-1d5e6f7a8b9c"
        assert skipped.where == "eql_sequence.toml" and "EQL" in skipped.reason

    def test_a_query_that_cannot_be_read_names_its_rule(self):
        result = load(toml_rule(query="free text only"))
        assert result.rules == [] and result.skipped[0].rule_id == "elastic:r-1"
        assert result.skipped[0].stage == "parse"


class TestThreshold:
    def table(self, body: str) -> str:
        return f"\n[rule.threshold]\n{body}\n"

    def test_window_and_group_fields(self):
        text = toml_rule(kind="threshold", window="now-9m", extra=self.table('field = "host.name"\nvalue = 5'))
        (rule,) = load(text).rules
        assert rule.correlation.group_by == ["host.name"] and rule.correlation.timespan_s == 540
        assert rule.correlation.bands == {"high": 5}

    @pytest.mark.parametrize(
        ("window", "seconds"), [(None, 360), ("now-30s", 30), ("now-2h", 7200), ("now-7d", 7 * 86_400)]
    )
    def test_window_units_and_default(self, window, seconds):
        text = toml_rule(kind="threshold", window=window, extra=self.table("field = []\nvalue = 1"))
        (rule,) = load(text).rules
        assert rule.correlation.timespan_s == seconds and rule.correlation.group_by == []

    @pytest.mark.parametrize("window", ["yesterday", "now-0m", "now-30d", "now-5w", "now--5m", "now-1e9m"])
    def test_unreadable_or_out_of_range_windows_are_skipped(self, window):
        text = toml_rule(kind="threshold", window=window, extra=self.table('field = ["a"]\nvalue = 2'))
        assert "time window" in skip_reason(text)

    @pytest.mark.parametrize(
        ("body", "fragment"),
        [
            ("value = 0", "at least 1"),
            ("value = -3", "at least 1"),
            ("value = true", "at least 1"),
            ('value = "5"', "at least 1"),
            ("field = []", "at least 1"),
            ('value = 3\ncardinality = [{ field = "user.name", value = 2 }]', "cardinality"),
            ("value = 3\nfield = " + str([f"f{i}" for i in range(9)]).replace("'", '"'), "more than 8"),
        ],
    )
    def test_bad_thresholds_are_skipped(self, body, fragment):
        assert fragment in skip_reason(toml_rule(kind="threshold", extra=self.table(body)))

    def test_threshold_rule_without_a_threshold_table(self):
        assert "threshold" in skip_reason(toml_rule(kind="threshold"))

    def test_group_fields_that_are_not_text_are_ignored(self):
        text = toml_rule(kind="threshold", extra=self.table('field = ["a", 5, "b"]\nvalue = 2'))
        assert load(text).rules[0].correlation.group_by == ["a", "b"]


class TestBadFiles:
    @pytest.mark.parametrize(
        ("text", "fragment"),
        [
            ("", "no [rule] table"),
            ("[metadata]\nmaturity = 'production'", "no [rule] table"),
            ("rule = 5", "no [rule] table"),
            ("[rule", "not valid TOML"),
            ("\x00\x01\x02", "not valid TOML"),
            ("[rule]\nname = 'x'\nname = 'y'", "not valid TOML"),
            ("[rule]\nname = 'x'", "no rule_id"),
            ("[rule]\nrule_id = 5\nquery = 'a:b'", "no rule_id"),
            ("[rule]\nrule_id = ''\nquery = 'a:b'", "no rule_id"),
            ("[rule]\nrule_id = 'x'", "no query"),
            ("[rule]\nrule_id = 'x'\nquery = 5", "no query"),
        ],
    )
    def test_files_that_are_not_rules(self, text, fragment):
        result = load(text)
        assert result.rules == [] and len(result.skipped) == 1
        assert fragment in result.skipped[0].reason

    def test_deeply_nested_toml_does_not_crash(self):
        result = load("a = " + "[" * 5000 + "]" * 5000)
        assert result.rules == [] and len(result.skipped) == 1

    def test_non_text_lists_and_tables_are_tolerated(self):
        extra = "\n".join(
            [
                "[[rule.threat]]",
                "framework = 'x'",
                "technique = 5",
                "tactic = 'oops'",
            ]
        )
        (rule,) = load(toml_rule(extra=extra)).rules
        assert rule.attack == []

    def test_odd_attack_ids_are_dropped(self):
        extra = (
            "[[rule.threat]]\nframework = 'MITRE ATT&CK'\n[[rule.threat.technique]]\nid = 'not-an-id'\n"
            "[[rule.threat.technique]]\nid = 't1059'\n[rule.threat.tactic]\nname = 'Execution & More'\n"
        )
        (rule,) = load(toml_rule(extra=extra)).rules
        assert rule.attack == ["T1059"]
        assert "attack.execution_more" in rule.tags and "attack.t1059" in rule.tags

    def test_overlong_fields_are_trimmed_not_fatal(self):
        text = toml_rule().replace('name = "Test rule"', 'name = "x"\ndescription = "' + "d" * 9000 + '"')
        (rule,) = load(text).rules
        assert len(rule.description) == 4000

    def test_oversize_id_is_skipped_not_raised(self):
        result = load(toml_rule(rule_id="i" * 300))
        assert result.rules == [] and result.skipped[0].stage == "map"

    def test_skip_where_names_the_file(self):
        result = ElasticTomlLoader().parse("[rule", "rules/x/y.toml", PROVENANCE)
        assert result.skipped[0].where == "rules/x/y.toml" and result.skipped[0].stage == "parse"


@pytest.mark.parametrize("name", ["aws_cloudtrail_stopped.toml", "okta_account_lockouts.toml"])
def test_every_fixture_rule_compiles(name):
    from tests.rules.loader_check import assert_compiles

    result = ElasticTomlLoader().load_file(FIXTURES / name, FIXTURES, PROVENANCE)
    assert result.rules
    assert_compiles(result.rules)
