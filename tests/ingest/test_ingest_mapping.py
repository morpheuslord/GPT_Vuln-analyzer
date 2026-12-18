"""MappingSpec, the safe spec compiler and value transforms."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from gva.errors import ConfigError
from gva.ingest.mapping import (
    ClassRule,
    FieldMap,
    MappingSpec,
    PatternChecker,
    SpecCompiler,
    SpecSafetyError,
    TransformError,
    ValueTransformer,
    YamlGuard,
    lookup,
)
from gva.ingest.parsers import ParsedRecord, ParserSpec


def spec(**overrides: Any) -> MappingSpec:
    data: dict[str, Any] = {
        "name": "custom_api",
        "parser": {"kind": "json_lines"},
        "default_class_uid": 6003,
        "fields": [
            {"source": "ts", "target": "time", "transform": "iso8601"},
            {"source": "op", "target": "api.operation"},
            {"source": "who", "target": "actor.user.uid"},
            {"source": "ip", "target": "src_endpoint.ip", "transform": "ip"},
            {"source": "where", "target": "cloud.region"},
        ],
        "principal": "who",
        "operation": "op",
    }
    data.update(overrides)
    return MappingSpec.model_validate(data)


def record(fields: dict[str, Any], index: int = 0) -> ParsedRecord:
    return ParsedRecord(index, fields, json.dumps(fields))


def dumped(event: Any) -> dict[str, Any]:
    return event.model_dump(mode="json", by_alias=True, exclude_none=True)


GOOD = {
    "ts": "2026-12-16T08:00:00Z",
    "op": "StopLogging",
    "who": "arn:aws:iam::1:user/bob",
    "ip": "198.51.100.7:443",
    "where": "us-east-1",
    "extra": {"deep": 1},
}


def test_compile_and_map_cloudtrail_like_record() -> None:
    compiled = SpecCompiler().compile(spec())
    mapped = compiled.map(record(GOOD))
    assert mapped.error is None and mapped.event is not None
    event = dumped(mapped.event)
    assert event["class_uid"] == 6003 and event["type_uid"] == 600300
    assert event["time"] == int(datetime(2026, 12, 16, 8, tzinfo=UTC).timestamp() * 1000)
    assert event["api"]["operation"] == "StopLogging"
    assert event["actor"]["user"]["uid"] == "arn:aws:iam::1:user/bob"
    assert event["src_endpoint"]["ip"] == "198.51.100.7"
    assert event["cloud"]["region"] == "us-east-1"
    assert event["metadata"]["version"] == "1.1.0"
    assert mapped.index["principal"] == "arn:aws:iam::1:user/bob"
    assert mapped.index["operation"] == "StopLogging"
    assert mapped.index["src_ip"] == "198.51.100.7"  # falls back on the mapped event
    assert mapped.index["region"] == "us-east-1"


def test_unmapped_kept() -> None:
    mapped = SpecCompiler().compile(spec()).map(record(GOOD))
    assert mapped.event is not None
    assert mapped.event.unmapped == {"extra.deep": 1}
    assert mapped.event.raw_data == json.dumps(GOOD)


def test_class_rules_first_match_wins() -> None:
    rules = [
        {"field": "op", "equals": ["ConsoleLogin"], "class_uid": 3002, "activity_id": 1},
        {"field": "op", "matches": "^Create", "class_uid": 3001},
        {"field": "op", "matches": "Login", "class_uid": 3001},
    ]
    fields = [{"source": "ts", "target": "time", "transform": "iso8601"}, {"source": "op", "target": "message"}]
    compiled = SpecCompiler().compile(spec(class_rules=rules, fields=fields))
    login = compiled.map(record({"ts": "2026-12-16T08:00:00Z", "op": "ConsoleLogin"}))
    assert login.event is not None and login.event.class_uid == 3002 and login.event.activity_id == 1
    create = compiled.map(record({"ts": "2026-12-16T08:00:00Z", "op": "CreateUser"}))
    assert create.event is not None and create.event.class_uid == 3001
    other = compiled.map(record({"ts": "2026-12-16T08:00:00Z", "op": "GetObject"}))
    assert other.event is not None and other.event.class_uid == 6003


def test_unknown_target_rejected() -> None:
    bad = spec(
        fields=[{"source": "ts", "target": "time", "transform": "iso8601"}, {"source": "a", "target": "no.such"}]
    )
    with pytest.raises(SpecSafetyError, match=r"fields\[1\]\.target"):
        SpecCompiler().compile(bad)
    whole_object = spec(fields=[{"source": "a", "target": "actor.user"}])
    with pytest.raises(SpecSafetyError):
        SpecCompiler().compile(whole_object)
    excluded = spec(fields=[{"source": "a", "target": "raw_data"}])
    with pytest.raises(SpecSafetyError):
        SpecCompiler().compile(excluded)
    with pytest.raises(SpecSafetyError, match="constants"):
        SpecCompiler().compile(spec(constants={"not.real": 1}))
    with pytest.raises(SpecSafetyError, match="9999"):
        SpecCompiler().compile(spec(default_class_uid=9999))


@pytest.mark.parametrize(
    "pattern",
    [
        r"(a+)+$",
        r"(a|aa)*b",
        r"(\w+\s?)*$",
        r"(a)\1",
        r"(?P<x>a*)*",
        r"(?:\S+)+x",
        r"\S+\S+$",
        r"(a{2,})+",
        "(",
        "x" * 2001,
    ],
)
def test_redos_patterns_rejected(pattern: str) -> None:
    with pytest.raises(SpecSafetyError, match=r"parser\.pattern"):
        PatternChecker().check(pattern, "parser.pattern")


@pytest.mark.parametrize(
    "pattern",
    [
        r"^(\S+) (\S+)$",
        r"^(?P<type>\S+) (?P<time>\S+) \"(?P<request>[^\"]*)\" (?P<rest>.*)$",
        r"^(?:<(?P<pri>\d{1,3})>)?(?P<msg>.*)$",
        r"(a|b){1,5}",
        r"[a-z]+-\d+",
    ],
)
def test_safe_patterns_accepted(pattern: str) -> None:
    assert PatternChecker().check(pattern, "p").pattern == pattern


def test_builtin_patterns_pass_the_checker() -> None:
    from gva.ingest.formats import BUILTIN_SPECS

    for builtin in BUILTIN_SPECS:
        SpecCompiler().compile(builtin)


def test_regex_spec_needs_named_groups_and_pattern_only_for_regex() -> None:
    fields = [{"source": "t", "target": "time", "transform": "clf_time"}]
    with pytest.raises(SpecSafetyError, match="named groups"):
        SpecCompiler().compile(spec(parser={"kind": "regex", "pattern": r"^(\S+)$"}, fields=fields))
    with pytest.raises(SpecSafetyError, match="required"):
        SpecCompiler().compile(spec(parser={"kind": "regex"}, fields=fields))
    with pytest.raises(SpecSafetyError, match="only used"):
        SpecCompiler().compile(spec(parser={"kind": "json_lines", "pattern": "^x$"}))
    with pytest.raises(SpecSafetyError, match="fields is required"):
        SpecCompiler().compile(spec(parser={"kind": "quoted_delimited"}))
    with pytest.raises(SpecSafetyError, match="class_rules"):
        SpecCompiler().compile(spec(class_rules=[{"field": "op", "matches": "(a+)+", "class_uid": 6003}]))


def test_untrusted_spec_parser_has_shorter_lines() -> None:
    compiled = SpecCompiler().compile(spec(origin="llm"))
    parser = compiled.parser()
    records = list(parser.parse('{"ts": "' + "x" * 9000 + '"}\n'))
    assert records == [] and parser.errors == 1


@pytest.mark.parametrize(
    ("transform", "value", "expected"),
    [
        ("none", {"a": 1}, {"a": 1}),
        ("str", 5, "5"),
        ("int", "42", 42),
        ("int", "42.0", 42),
        ("float", "1.5", 1.5),
        ("lower", "ABC", "abc"),
        ("upper", "abc", "ABC"),
        ("epoch_s", "1797408000", 1797408000000),
        ("epoch_s", 1797408000.5, 1797408000500),
        ("epoch_ms", "1797408000123", 1797408000123),
        ("iso8601", "2026-12-16T08:00:00Z", 1797408000000),
        ("iso8601", "2026-12-16T08:00:00.1234567Z", 1797408000123),
        ("iso8601", "2026-12-16T09:00:00+01:00", 1797408000000),
        ("clf_time", "10/Oct/2000:13:55:36 -0700", 971211336000),
        ("clf_time", "[16/Dec/2026:08:00:00 +0000]", 1797408000000),
        ("w3c_datetime", "2026-12-16 08:00:00", 1797408000000),
        ("ip", "10.0.0.1:443", "10.0.0.1"),
        ("ip", "[2001:db8::1]:443", "2001:db8::1"),
        ("ip", "2001:db8::1", "2001:db8::1"),
        ("bool", "Yes", True),
        ("bool", "false", False),
        ("bool", True, True),
    ],
)
def test_transforms(transform: str, value: Any, expected: Any) -> None:
    rule = FieldMap(source="x", target="message", transform=transform)  # type: ignore[arg-type]
    assert ValueTransformer().apply(rule, value, None) == expected


def test_syslog_time_uses_the_given_year() -> None:
    rule = FieldMap(source="x", target="time", transform="syslog_time")
    moment = ValueTransformer().apply(rule, "Dec 16 08:00:00", 2026)
    assert moment == 1797408000000
    assert ValueTransformer().apply(rule, "Dec  6 08:00:00.5", 2025) == int(
        datetime(2025, 12, 6, 8, 0, 0, 500000, tzinfo=UTC).timestamp() * 1000
    )
    with pytest.raises(TransformError, match="no year"):
        ValueTransformer().apply(rule, "Dec 16 08:00:00", None)
    assert ValueTransformer().apply(rule, "2026-12-16T08:00:00Z", None) == 1797408000000


@pytest.mark.parametrize(
    ("transform", "value"),
    [
        ("int", "4.5"),
        ("int", True),
        ("int", "lots"),
        ("float", "nan"),
        ("float", "inf"),
        ("bool", "maybe"),
        ("ip", "999.1.1.1"),
        ("ip", "not an ip"),
        ("iso8601", "yesterday"),
        ("iso8601", "9999-01-01T00:00:00Z"),
        ("epoch_s", "-5"),
        ("epoch_ms", "1e30"),
        ("clf_time", "16/Foo/2026:08:00:00 +0000"),
        ("map", "unknown"),
    ],
)
def test_bad_values_raise_transform_error(transform: str, value: Any) -> None:
    rule = FieldMap(source="x", target="message", transform=transform, value_map={"k": 1})  # type: ignore[arg-type]
    with pytest.raises(TransformError):
        ValueTransformer().apply(rule, value, 2026)


def test_bad_time_gives_error_record() -> None:
    compiled = SpecCompiler().compile(spec())
    for value in ("yesterday", "9999-01-01T00:00:00Z", None):
        fields = dict(GOOD, ts=value) if value is not None else {k: v for k, v in GOOD.items() if k != "ts"}
        mapped = compiled.map(record(fields))
        assert mapped.event is None
        assert mapped.time_invalid and (mapped.error or "").startswith("time:")
        assert mapped.index["principal"] == "arn:aws:iam::1:user/bob"  # still indexed for the store


def test_bad_non_time_value_goes_to_unmapped() -> None:
    mapped = SpecCompiler().compile(spec()).map(record(dict(GOOD, ip="not-an-ip")))
    assert mapped.event is not None and mapped.event.unmapped["ip"] == "not-an-ip"
    assert mapped.event.src_endpoint is None


def test_error_code_success_values_are_not_errors() -> None:
    errors = spec(fields=[{"source": "ts", "target": "time", "transform": "iso8601"}], error_code="err")
    compiled = SpecCompiler().compile(errors)
    for value, expected in (("OK", None), ("0", None), ("-", None), ("AccessDenied", "AccessDenied"), (7, "7")):
        assert compiled.map(record({"ts": "2026-12-16T08:00:00Z", "err": value})).index["error_code"] == expected


def test_spec_schema_reasoning_first() -> None:
    assert next(iter(MappingSpec.model_json_schema()["properties"])) == "reasoning"


def test_value_map_size_cap() -> None:
    with pytest.raises(ValidationError):
        FieldMap(source="a", target="status", transform="map", value_map={str(i): i for i in range(257)})
    with pytest.raises(SpecSafetyError, match="value_map"):
        SpecCompiler().compile(spec(fields=[{"source": "a", "target": "status", "transform": "map"}]))


@pytest.mark.parametrize("name", ["A", "x", "1abc", "has-dash", "x" * 50, "drop table", ""])
def test_name_pattern(name: str) -> None:
    with pytest.raises(ValidationError):
        spec(name=name)


def test_spec_limits() -> None:
    with pytest.raises(ValidationError):
        spec(fields=[{"source": f"f{i}", "target": "message"} for i in range(257)])
    with pytest.raises(ValidationError):
        spec(constants={f"k{i}": i for i in range(65)})
    with pytest.raises(ValidationError):
        ClassRule(field="op", class_uid=6003)
    with pytest.raises(ValidationError):
        ClassRule(field="op", equals=["a"], matches="a", class_uid=6003)
    with pytest.raises(ValidationError):
        FieldMap(source="has space", target="message")
    with pytest.raises(ValidationError):
        spec(origin="system")


def test_lookup_prefers_dotted_keys() -> None:
    node = {"a.b": 1, "a": {"b": 2}, "claims": {"http://x.org/upn": "u"}}
    assert lookup(node, "a.b") == 1
    assert lookup(node, "claims.http://x.org/upn") == "u"
    assert lookup(node, "missing.path") is None
    assert lookup([1], "a") is None


def test_yaml_guard_refuses_aliases_and_junk() -> None:
    assert YamlGuard.load("a: 1\nb: [x, y]\n", "f") == {"a": 1, "b": ["x", "y"]}
    bomb = "a: &a [x, x]\nb: &b [*a, *a]\nc: [*b, *b]\n"
    with pytest.raises(ConfigError, match="anchors"):
        YamlGuard.load(bomb, "bomb.yml")
    with pytest.raises(ConfigError, match="not valid YAML"):
        YamlGuard.load("a: [unclosed\n", "bad.yml")
    with pytest.raises(ConfigError, match="larger"):
        YamlGuard.load("a: " + "x" * (YamlGuard.MAX_BYTES + 1), "big.yml")
    with pytest.raises(ConfigError):
        YamlGuard.load("!!python/object/apply:os.system ['true']\n", "evil.yml")


def test_parser_spec_round_trip() -> None:
    assert spec().parser == ParserSpec(kind="json_lines")
