"""The rule compiler: field maps in the backend, plain (event) rules, families, escalations and hostile input."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from gva.ingest.detectors import backend_class
from gva.ingest.store import StoredRecord
from gva.rules.compiler import CompiledRule, RuleCompiler
from gva.rules.fields import FieldCatalog
from gva.rules.model import Escalation, LogSource, RuleSkipped
from tests.rules.compiler_fakes import Rig, at, cloud, flow, login, spec, web

CLOUDTRAIL = LogSource(product="aws", service="cloudtrail")
WEBSERVER = LogSource(category="webserver")


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[object]:
    made: list[Rig] = []

    def build(records: list[StoredRecord]) -> Rig:
        made.append(Rig(tmp_path, records))
        return made[-1]

    yield build
    for item in made:
        item.close()


@pytest.fixture(scope="module")
def compiler() -> RuleCompiler:
    return RuleCompiler(FieldCatalog.load())


# --- the backend hook ------------------------------------------------------------------------


def test_backend_default_rendering_is_unchanged_without_a_resolver() -> None:
    backend = backend_class()()
    assert backend.field_resolver is None
    assert backend.escape_and_quote_field("a.b") == 'json_extract_string(raw, \'$."a"."b"\')'
    backend.field_resolver = lambda name: f"mapped({name})"
    assert backend.escape_and_quote_field("a.b") == "mapped(a.b)"
    # A second backend is not affected by the first one's resolver.
    assert backend_class()().field_resolver is None


def test_cloud_rules_compile_to_the_same_where_as_the_old_detector(compiler: RuleCompiler) -> None:
    from sigma.rule import SigmaRule

    detection = {"sel": {"eventName|startswith": "Delete", "userIdentity.type": "IAMUser"}, "condition": "sel"}
    compiled = compiler.compile(spec(detection, CLOUDTRAIL))
    old = backend_class()().convert_rule(
        SigmaRule.from_dict(
            {"title": "x", "logsource": {"product": "aws", "service": "cloudtrail"}, "detection": detection}
        )
    )
    assert f"({old[0]})" in compiled.sql
    assert compiled.formats == ["cloudtrail"] and compiled.kind == "event"
    assert "format IN ('cloudtrail')" in compiled.sql


def test_compiled_rule_is_a_model(compiler: RuleCompiler) -> None:
    assert isinstance(compiler.compile(spec()), CompiledRule)


# --- event rules ---------------------------------------------------------------------------


def test_cloud_rule_matches_its_format_only(rig) -> None:  # type: ignore[no-untyped-def]
    other = cloud(1, 1, "DeleteTrail")
    other = other.model_copy(update={"record_id": "C-other", "format": "azure_activity"})
    r = rig([cloud(0, 0, "DeleteTrail"), cloud(2, 2, "GetObject"), other, cloud(3, 3, "DeleteTrail", user="bob")])
    rows = r.run(spec({"sel": {"eventName": "DeleteTrail"}, "condition": "sel"}, CLOUDTRAIL))
    assert sorted(row["record_id"] for row in rows) == ["C00000", "C00003"]
    assert {row["subject"] for row in rows} == {"alice", "bob"}


def test_web_taxonomy_fields_read_the_ocsf_view(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig([
        web(0, 0, path="/admin?x=1&y=2"),
        web(1, 1, path="/index"),
        web(2, 2, path="/a?q=%253Cscript%253E", src="198.51.100.9"),
    ])  # fmt: skip

    def ids(detection: dict) -> list[str]:  # type: ignore[type-arg]
        return [row["record_id"] for row in r.run(spec(detection, WEBSERVER))]

    assert ids({"s": {"cs-uri-stem": "/admin"}, "condition": "s"}) == ["W00000"]
    assert ids({"s": {"cs-uri-query": "x=1&y=2"}, "condition": "s"}) == ["W00000"]
    assert ids({"s": {"cs-uri-decoded|contains": "<script>"}, "condition": "s"}) == ["W00002"]
    assert ids({"s": {"c-ip": "198.51.100.9"}, "condition": "s"}) == ["W00002"]
    assert ids({"s": {"sc-status": 404, "cs-method": "GET"}, "condition": "s"}) == ["W00000", "W00001", "W00002"]
    assert ids(
        {"s": {"c-useragent|startswith": "curl"}, "n": {"cs-uri-stem": "/index"}, "condition": "s and not n"}
    ) == ["W00000", "W00002"]


def test_subject_fields_and_default_subject(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig([web(0, 0, src="198.51.100.9")])
    by_default = r.run(spec({"s": {"sc-status": 404}, "condition": "s"}, WEBSERVER))
    named = r.run(spec({"s": {"sc-status": 404}, "condition": "s"}, WEBSERVER, subject_fields=["cs-method", "c-ip"]))
    assert by_default[0]["subject"] == "198.51.100.9"
    assert named[0]["subject"] == "GET / 198.51.100.9"


def test_windows_event_data_and_event_id_filter(rig) -> None:  # type: ignore[no-untyped-def]
    def event(index: int, op: str, image: str, fmt: str = "windows_json") -> StoredRecord:
        body = {"EventID": op, "EventData": {"NewProcessName": image, "CommandLine": "cmd /c whoami"}}
        return StoredRecord(record_id=f"X{index}", object_uri="mem://w", format=fmt, class_uid=0, time=at(index),
                            operation=op, raw=json.dumps(body))  # fmt: skip

    r = rig([event(0, "4688", "C:\\Windows\\System32\\cmd.exe"), event(1, "4624", "C:\\Windows\\System32\\cmd.exe"),
             event(2, "1", "C:\\x\\cmd.exe", "windows_evtx"), event(3, "4688", "C:\\x\\calc.exe"),
             event(4, "4688", "C:\\x\\cmd.exe", "json_app")])  # fmt: skip
    rule = spec({"s": {"Image|endswith": "\\cmd.exe", "CommandLine|contains": "whoami"}, "condition": "s"},
                LogSource(product="windows", category="process_creation"))  # fmt: skip
    assert sorted(row["record_id"] for row in r.run(rule)) == ["X0", "X2"]
    by_id = spec({"s": {"EventID": 4624}, "condition": "s"}, LogSource(product="windows", service="security"))
    assert [row["record_id"] for row in r.run(by_id)] == ["X1"]


def test_fieldmap_on_the_rule_beats_the_log_source_map(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig([cloud(0, 0, "DeleteTrail")])
    ecs = spec({"s": {"event.action": "DeleteTrail"}, "condition": "s"}, CLOUDTRAIL, fieldmap="ecs")
    assert len(r.run(ecs)) == 1
    # With the ECS map the raw key names are no longer a fallback.
    with pytest.raises(RuleSkipped, match="unmapped field eventName"):
        r.compiler.compile(spec({"s": {"eventName": "DeleteTrail"}, "condition": "s"}, CLOUDTRAIL, fieldmap="ecs"))


def test_wazuh_map_reads_the_line_and_unknown_fields_from_raw(rig) -> None:  # type: ignore[no-untyped-def]
    rec = StoredRecord(
        record_id="Z1", object_uri="mem://s", format="syslog", class_uid=0, time=at(0),
        line="sshd: boom", raw=json.dumps({"srcgeoip": "NL"}),
    )  # fmt: skip
    r = rig([rec])
    rule = spec({"s": {"message|contains": "boom", "srcgeoip": "NL"}, "condition": "s"},
                LogSource(product="linux", service="syslog"), fieldmap="wazuh")  # fmt: skip
    assert [row["record_id"] for row in r.run(rule)] == ["Z1"]


# --- skips ---------------------------------------------------------------------------------


def test_unmapped_field_is_skipped_with_reason(compiler: RuleCompiler) -> None:
    with pytest.raises(RuleSkipped) as caught:
        compiler.compile(spec({"s": {"cs-cookie": "x"}, "condition": "s"}, WEBSERVER))
    assert (caught.value.stage, caught.value.reason) == ("map", "unmapped field cs-cookie")


def test_unsupported_logsource_and_unknown_map_are_skips(compiler: RuleCompiler) -> None:
    with pytest.raises(RuleSkipped, match="unsupported logsource macos/unified/\\*"):
        compiler.compile(spec(None, LogSource(product="macos", service="unified")))
    with pytest.raises(RuleSkipped, match="unknown field map"):
        compiler.compile(spec(None, WEBSERVER, fieldmap="nonsense"))


def test_a_selection_name_that_is_not_there_is_a_skip(compiler: RuleCompiler) -> None:
    with pytest.raises(RuleSkipped, match="no selection named"):
        # model_copy skips the check RuleSpec makes on construction, so the compiler's own check is what fires.
        base = spec({"sel": {"eventName": "x"}, "condition": "sel"}, CLOUDTRAIL)
        compiler.compile(base.model_copy(update={"escalations": [Escalation(selection="ghost", level="high")]}))


def test_keyword_search_is_skipped_on_family_logs_but_fine_on_events(compiler: RuleCompiler) -> None:
    keyword = {"kw": ["boom"], "condition": "kw"}
    with pytest.raises(RuleSkipped, match="keyword searches"):
        compiler.compile(spec(keyword))
    assert "CAST(raw AS VARCHAR)" in compiler.compile(spec(keyword, CLOUDTRAIL)).sql


def test_pysigma_trouble_becomes_a_compile_skip(compiler: RuleCompiler) -> None:
    for detection in (
        {"s": {"eventName|re": "a" * 5000}, "condition": "s"},
        {"s": {"eventName": "a\x00b"}, "condition": "s"},
        {"s": {"eventName": "x"}, "condition": "s | count() > 3"},
        {"s": {"eventName|nosuchmodifier": "x"}, "condition": "s"},
        {"s": {"eventName": "a" * 10, "eventSource|cidr": "not-a-cidr"}, "condition": "s"},
        {"s": {"eventName": {"nested": "dict"}}, "condition": "s"},
        {"s": {"eventName": "x"}, "condition": "nothing_called_this"},
    ):
        with pytest.raises(RuleSkipped) as caught:
            compiler.compile(spec(detection, CLOUDTRAIL))
        assert caught.value.stage == "compile"


def test_hostile_field_names_never_reach_sql(compiler: RuleCompiler) -> None:
    for name in ("eventName'; DROP TABLE events; --", 'a"b', "a" * 300, "a..b", "a\x00b"):
        with pytest.raises(RuleSkipped):
            compiler.compile(spec({"s": {name: "x"}, "condition": "s"}, CLOUDTRAIL))


@pytest.mark.parametrize(
    "detection",
    [
        {"s": {"a": "x"}, "condition": "s and and"},
        {"s": {"a": "x"}, "condition": ""},
        {"s": {"a": "x"}, "condition": "nope"},
        {"s": {"a|re": "("}, "condition": "s"},
        {"s": {"a": "x"}, "condition": "(" * 3000 + "s" + ")" * 3000},
        {"s": {"a|cidr": "zzz"}, "condition": "s"},
        {"s": {"a|zzz": "x"}, "condition": "s"},
        {"s": {"a": {"b": 1}}, "condition": "s"},
        {"s": None, "condition": "s"},
        {"s": {"a": 10**400}, "condition": "s"},
        {"s": {"a": "x"}, "condition": "1 of nothing*"},
    ],
)
def test_broken_detections_become_skips_not_crashes(compiler: RuleCompiler, detection: dict) -> None:  # type: ignore[type-arg]
    with pytest.raises(RuleSkipped):
        compiler.compile(spec(detection, CLOUDTRAIL))


def test_hostile_values_stay_inside_their_literal(rig) -> None:  # type: ignore[no-untyped-def]
    evil = "'; DROP TABLE events; --"
    r = rig([cloud(0, 0, evil), cloud(1, 1, "Other")])
    rule = spec(
        {"s": {"eventName": evil}, "t": {"eventName|re": "^(?:'|\")+; DROP"}, "condition": "s or t"}, CLOUDTRAIL
    )
    compiled = r.compiler.compile(rule)
    assert "'''; DROP TABLE events; --'" in compiled.sql
    assert [row["record_id"] for row in r.store.query(compiled.sql)] == ["C00000"]
    assert r.store.count() == 2


# --- families ------------------------------------------------------------------------------


def test_web_family_target_is_url_decoded_and_method_is_available(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig([web(0, 0, path="/a?q=1%2520union%2520select"), web(1, 1, path="/fine", code=200)])
    rule = spec({"s": {"target|contains": "union select", "method": "GET"}, "condition": "s"})
    rows = r.run(rule)
    assert [row["record_id"] for row in rows] == ["W00000"]
    assert rows[0]["subject"] == "203.0.113.5"


def test_network_virtual_fields(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig([flow(0, 0, "10.0.0.1", "8.8.8.8", 443, "ACCEPT"), flow(1, 1, "10.0.0.1", "10.0.0.2", 22, "REJECT"),
             flow(2, 2, "8.8.4.4", "10.0.0.2", 22, "ACCEPT")])  # fmt: skip
    ids = lambda d: [row["record_id"] for row in r.run(spec(d, LogSource(product="gva", category="network")))]  # noqa: E731
    assert ids({"s": {"denied": True}, "condition": "s"}) == ["N00001"]
    assert ids({"s": {"denied": False, "dport": [22, 23]}, "condition": "s"}) == ["N00002"]
    assert ids({"s": {"src_is_private": True, "dst_is_public": True}, "condition": "s"}) == ["N00000"]
    assert ids({"s": {"src_is_public": True, "accepted": True, "format": "vpc_flow"}, "condition": "s"}) == ["N00002"]


def test_auth_family_reads_sign_in_lines(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig([login(0, 0, False), login(1, 1, True, ip="203.0.113.77"), web(2, 2)])
    fails = r.run(
        spec({"s": {"outcome": "failure", "user": "bob"}, "condition": "s"}, LogSource(product="gva", category="auth"))
    )
    assert [(row["record_id"], row["subject"]) for row in fails] == [("L00000", "198.51.100.7")]


def test_app_family_error_flag(rig) -> None:  # type: ignore[no-untyped-def]
    def line(index: int, text: str) -> StoredRecord:
        return StoredRecord(record_id=f"A{index}", object_uri="mem://app/app.log", format="json_app", time=at(index),
                            ocsf=json.dumps({"message": text}), line=text)  # fmt: skip

    r = rig([line(0, "ERROR db timeout"), line(1, "all good")])
    rows = r.run(spec({"s": {"is_error": True}, "condition": "s"}, LogSource(product="gva", category="app")))
    assert [(row["record_id"], row["subject"]) for row in rows] == [("A0", "app.log")]


# --- escalations ---------------------------------------------------------------------------


def test_escalation_marks_rows_whose_other_selection_matches(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig([web(0, 0, path="/a?q=union%20select", code=200), web(1, 1, path="/b?q=union%20select", code=404)])
    rule = spec(
        {"attack": {"target|contains": "union select"}, "served": {"code": 200}, "condition": "attack"},
        escalations=[Escalation(selection="served", level="high")],
    )
    rows = {row["record_id"]: row["escalated_level"] for row in r.run(rule)}
    assert rows == {"W00000": "high", "W00001": None}


def test_the_highest_escalation_level_wins(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig([web(0, 0, code=200)])
    rule = spec(
        {"base": {"code": 200}, "a": {"method": "GET"}, "b": {"src": "203.0.113.5"}, "condition": "base"},
        escalations=[Escalation(selection="a", level="medium"), Escalation(selection="b", level="critical")],
    )
    assert r.run(rule)[0]["escalated_level"] == "critical"


# --- the store hook ------------------------------------------------------------------------


def test_prepare_can_run_twice_and_functions_work(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig([web(0, 0)])
    r.compiler.prepare(r.store)
    assert r.store.query("SELECT gva_url_decode('a%2520b') AS x, gva_base_domain('a.b.example.com') AS d")[0] == {
        "x": "a b", "d": "example.com"}  # fmt: skip
    assert r.store.query("SELECT gva_longest_label(NULL) AS n, gva_denied(NULL, NULL) AS d")[0] == {
        "n": None,
        "d": False,
    }


# --- raw/ocsf references and row caps --------------------------------------------------------


def test_a_raw_reference_on_a_family_relation_is_skipped_at_compile_time(compiler: RuleCompiler) -> None:
    # The ecs map reads event.action from a raw/ocsf column, which a web family relation does not carry.
    web_source = LogSource(product="gva", category="web")
    rule = spec({"s": {"event.action": "x"}, "condition": "s"}, web_source, fieldmap="ecs")
    with pytest.raises(RuleSkipped, match=r"needs (raw|ocsf), which this log source does not have"):
        compiler.compile(rule)


def test_max_rows_bounds_what_an_event_rule_returns(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig([web(i, i, src=f"203.0.113.{i}") for i in range(12)])
    capped = RuleCompiler(FieldCatalog.load(), max_rows=5)
    assert capped.MAX_EVENT_ROWS == 5
    assert len(r.store.query(capped.compile(spec()).sql)) == 5
    assert len(r.run(spec())) == 12


def test_family_rows_bounds_the_family_relation(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig([web(i, i, src=f"203.0.113.{i}") for i in range(12)])
    capped = RuleCompiler(FieldCatalog.load(), family_rows=4)
    assert len(r.store.query(capped.compile(spec()).sql)) == 4


def test_max_rows_also_caps_correlation_input() -> None:
    capped = RuleCompiler(FieldCatalog.load(), max_rows=7)
    assert capped.MAX_CORRELATION_ROWS == 7
    # An absurd value never raises the built-in ceiling or drops below one row.
    assert RuleCompiler(FieldCatalog.load(), max_rows=10**12).MAX_EVENT_ROWS == RuleCompiler.MAX_EVENT_ROWS
    assert RuleCompiler(FieldCatalog.load(), max_rows=0).MAX_EVENT_ROWS == 1
