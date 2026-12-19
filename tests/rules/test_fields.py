"""Field references, field maps, the log source table and the catalog that loads them."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from gva.errors import ConfigError
from gva.ingest.formats import BUILTIN_SPECS
from gva.rules.fields import VIRTUAL_FIELDS, FieldCatalog, FieldMap, FieldRef, LogSourceEntry
from gva.rules.model import LogSource, RuleSkipped
from tests.rules.compiler_fakes import spec

FORMATS = {item.name for item in BUILTIN_SPECS}


@pytest.fixture(scope="module")
def catalog() -> FieldCatalog:
    return FieldCatalog.load()


# --- the bundled data files ---------------------------------------------------------------------


def test_bundled_maps_are_the_four_shipped(catalog: FieldCatalog) -> None:
    assert {"sigma", "gva", "ecs", "wazuh"} <= set(catalog.maps)


def test_every_logsource_entry_names_real_formats_and_a_real_map(catalog: FieldCatalog) -> None:
    assert catalog.entries
    for entry in catalog.entries:
        assert set(entry.formats) <= FORMATS, entry
        assert entry.fieldmap in catalog.maps, entry
        if entry.family:
            assert entry.product == "gva"


def test_every_virtual_field_a_map_uses_exists(catalog: FieldCatalog) -> None:
    for loaded in catalog.maps.values():
        for ref in loaded.fields.values():
            assert ref.kind != "virtual" or ref.path in VIRTUAL_FIELDS


# What the old Sigma detector knew: log source -> formats, and its GCP field renames.
OLD_LOGSOURCES = {
    ("aws", "cloudtrail"): ["cloudtrail"],
    ("azure", "activitylogs"): ["azure_activity"],
    ("azure", "signinlogs"): ["entra_signin"],
    ("gcp", "gcp.audit"): ["gcp_audit"],
}
OLD_GCP_FIELDS = {
    "gcp.audit.method_name": "protoPayload.methodName",
    "gcp.audit.service_name": "protoPayload.serviceName",
    "gcp.audit.principal_email": "protoPayload.authenticationInfo.principalEmail",
    "gcp.audit.caller_ip": "protoPayload.requestMetadata.callerIp",
}


def test_the_four_existing_logsources_still_resolve(catalog: FieldCatalog) -> None:
    for (product, service), formats in OLD_LOGSOURCES.items():
        entry = catalog.resolve(LogSource(product=product, service=service))
        assert entry is not None and entry.formats == formats
        assert entry.unmapped == "raw"


def test_existing_gcp_field_names_resolve_the_same(catalog: FieldCatalog) -> None:
    for name, target in OLD_GCP_FIELDS.items():
        path = ".".join(f'"{part}"' for part in target.split("."))
        assert catalog.sql("sigma", name) == f"json_extract_string(raw, '$.{path}')"
    assert (
        catalog.sql("sigma", "data.protoPayload.request.name")
        == 'json_extract_string(raw, \'$."protoPayload"."request"."name"\')'
    )


def test_cloud_fields_read_the_raw_key_of_the_same_name(catalog: FieldCatalog) -> None:
    assert catalog.sql("sigma", "userIdentity.type", "raw") == 'json_extract_string(raw, \'$."userIdentity"."type"\')'
    with pytest.raises(RuleSkipped, match="unmapped field eventName"):
        catalog.sql("sigma", "eventName")


@pytest.mark.parametrize(
    ("logsource", "fields"),
    [
        (
            LogSource(category="webserver"),
            [
                "c-ip",
                "cs-method",
                "cs-uri-stem",
                "cs-uri-query",
                "sc-status",
                "c-useragent",
                "cs-host",
                "cs-referrer",
                "cs-uri-decoded",
            ],
        ),
        (
            LogSource(category="proxy"),
            ["c-ip", "cs-method", "cs-uri-stem", "cs-uri-query", "sc-status", "c-useragent", "cs-host", "cs-referrer"],
        ),
        (LogSource(category="dns"), ["query", "answer", "record_type", "src_ip"]),
        (LogSource(category="firewall"), ["src_ip", "dst_ip", "src_port", "dst_port", "action"]),
        (LogSource(product="linux", service="auth"), ["message", "user", "src_ip", "program"]),
        (LogSource(product="linux", service="sshd"), ["message", "user", "src_ip", "program"]),
        (LogSource(product="linux", service="syslog"), ["message", "user", "src_ip", "program"]),
        (
            LogSource(product="windows", service="security"),
            ["EventID", "Channel", "TargetUserName", "IpAddress", "LogonType", "User"],
        ),
        (
            LogSource(product="windows", category="process_creation"),
            ["EventID", "Image", "CommandLine", "ParentImage", "User"],
        ),
    ],
)
def test_sigma_taxonomy_fields_are_mapped(catalog: FieldCatalog, logsource: LogSource, fields: list[str]) -> None:
    entry = catalog.resolve(logsource)
    assert entry is not None
    for name in fields:
        assert catalog.sql(entry.fieldmap, name, entry.unmapped)


def test_ruling_cs_uri_decoded_is_the_url_decoded_target(catalog: FieldCatalog) -> None:
    assert "gva_url_decode" in catalog.sql("sigma", "cs-uri-decoded")


def test_windows_fields_read_event_data(catalog: FieldCatalog) -> None:
    entry = catalog.resolve(LogSource(product="windows", service="security"))
    assert entry is not None and entry.unmapped == "eventdata"
    assert (
        catalog.sql("sigma", "TargetUserName", "eventdata")
        == 'json_extract_string(raw, \'$."EventData"."TargetUserName"\')'
    )
    assert (
        catalog.sql("sigma", "WorkstationName", "eventdata")
        == 'json_extract_string(raw, \'$."EventData"."WorkstationName"\')'
    )


def test_gva_taxonomy_fields_all_resolve(catalog: FieldCatalog) -> None:
    taxonomy = {
        "network": [
            "src",
            "dst",
            "dport",
            "action",
            "state",
            "bytes",
            "denied",
            "accepted",
            "dst_is_public",
            "src_is_public",
            "src_is_private",
            "format",
        ],
        "web": ["src", "code", "path", "target", "ua", "host", "method", "format"],
        "dns": ["src", "query", "rcode", "base_domain", "label_entropy", "longest_label", "label_count", "format"],
        "auth": ["outcome", "user", "ip", "format", "message"],
        "app": ["source", "message", "is_error", "severity_id", "format"],
    }
    for category, names in taxonomy.items():
        entry = catalog.resolve(LogSource(product="gva", category=category))
        assert entry is not None and entry.family == category
        for name in names:
            assert catalog.sql("gva", name)


def test_ecs_and_wazuh_maps(catalog: FieldCatalog) -> None:
    for name in (
        "source.ip",
        "destination.ip",
        "destination.port",
        "event.action",
        "event.outcome",
        "user.name",
        "url.original",
        "url.path",
        "url.query",
        "http.request.method",
        "http.response.status_code",
        "user_agent.original",
        "dns.question.name",
        "process.name",
        "process.command_line",
        "process.executable",
        "process.parent.executable",
        "host.name",
        "cloud.region",
    ):
        assert catalog.sql("ecs", name)
    for name in ("message", "program", "src_ip", "dst_ip", "user", "url", "id", "status", "protocol", "action"):
        assert catalog.sql("wazuh", name)
    assert catalog.sql("wazuh", "message") == "line"
    assert catalog.sql("wazuh", "srcgeoip") == "json_extract_string(raw, '$.\"srcgeoip\"')"
    with pytest.raises(RuleSkipped, match="unmapped field"):
        catalog.sql("ecs", "file.hash.sha256")


def test_unmapped_field_is_skipped_with_reason(catalog: FieldCatalog) -> None:
    with pytest.raises(RuleSkipped) as caught:
        catalog.sql("sigma", "cs-cookie")
    assert caught.value.stage == "map"
    assert caught.value.reason == "unmapped field cs-cookie"


def test_unknown_field_map_is_a_skip(catalog: FieldCatalog) -> None:
    with pytest.raises(RuleSkipped, match="unknown field map"):
        catalog.sql("nope", "x")


def test_a_field_name_with_odd_characters_is_a_skip_not_sql(catalog: FieldCatalog) -> None:
    with pytest.raises(RuleSkipped):
        catalog.sql("sigma", "a'b", "raw")
    with pytest.raises(RuleSkipped):
        catalog.sql("sigma", "a;DROP", "eventdata")
    with pytest.raises(RuleSkipped):
        catalog.sql("sigma", "x" * 500, "raw")


# --- resolving log sources ----------------------------------------------------------------------


def test_most_specific_entry_wins_and_matching_ignores_case(catalog: FieldCatalog) -> None:
    generic = catalog.resolve(LogSource(product="Windows", service="security"))
    process = catalog.resolve(LogSource(product="windows", category="process_creation"))
    assert generic is not None and generic.operations == []
    assert process is not None and process.operations == ["1", "4688"]


def test_unknown_logsources_resolve_to_nothing(catalog: FieldCatalog) -> None:
    assert catalog.resolve(LogSource(product="macos", service="unified")) is None
    assert catalog.resolve(LogSource(product="okta", service="okta")) is None
    assert catalog.resolve(LogSource()) is None


def test_a_rule_broader_than_an_entry_does_not_match(catalog: FieldCatalog) -> None:
    # "linux" with no service is broader than every linux entry we ship.
    assert catalog.resolve(LogSource(product="linux")) is None


# --- field references ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "sql"),
    [
        ("raw:a.b", 'json_extract_string(raw, \'$."a"."b"\')'),
        ("ocsf:src_endpoint.ip", 'json_extract_string(ocsf, \'$."src_endpoint"."ip"\')'),
        ("raw:csHost", "json_extract_string(raw, '$.\"csHost\"')"),
        ("raw:@timestamp", "json_extract_string(raw, '$.\"@timestamp\"')"),
        ("col:principal", "principal"),
    ],
)
def test_field_ref_renders_sql(text: str, sql: str) -> None:
    assert FieldRef.parse(text).sql() == sql


@pytest.mark.parametrize(
    "text",
    [
        "a.b",
        "",
        ":",
        "sql:select 1",
        "raw",
        "raw:",
        "raw:a..b",
        "raw:.a",
        "raw:a.",
        "raw:a'b",
        'raw:a"b',
        "raw:a;b",
        "raw:a)b",
        "raw:a\x00b",
        "raw:a\nb",
        "raw:abc\n",
        "raw:" + "a" * 201,
        "raw:é",
        "col:nope",
        "col:raw; drop",
        "col:Principal",
        "col:1x",
        "virtual:nope",
        "virtual:",
        "RAW:a",
        "raw:$(whoami)",
        "ocsf:a'; --",
    ],
)
def test_field_ref_refuses_anything_but_the_four_forms(text: str) -> None:
    with pytest.raises((ValueError, ValidationError)):
        FieldRef.parse(text)


def test_field_ref_allows_the_documented_characters() -> None:
    assert FieldRef.parse("raw:a-b.c_d.e:f.$g.h i.@j").sql().count('"') == 12


def test_virtual_refs_wrap_their_sql_in_parentheses() -> None:
    assert FieldRef.parse("virtual:event_outcome").sql().startswith("(CASE WHEN error_code")


# --- field maps and files -----------------------------------------------------------------------


def test_field_map_parses_strings_and_rejects_the_rest() -> None:
    parsed = FieldMap.model_validate({"name": "x", "fields": {"a": "raw:b.c"}})
    assert parsed.fields["a"].kind == "raw"
    for bad in (
        {"name": "x", "fields": ["raw:a"]},
        {"name": "X Y", "fields": {}},
        {"name": "x", "fields": {"a": "b"}},
        {"name": "x", "fields": {"a": 5}},
        {"name": "x", "extra": 1},
        {"name": "x", "unmapped": "sql"},
    ):
        with pytest.raises((ValueError, ValidationError)):
            FieldMap.model_validate(bad)


def test_logsource_entry_validates_its_lists() -> None:
    for bad in (
        {"fieldmap": "x", "formats": ["a'b"]},
        {"fieldmap": "x", "operations": ["1; DROP"]},
        {"fieldmap": "x", "family": "nope"},
        {"fieldmap": "x", "bogus": 1},
        {"formats": []},
    ):
        with pytest.raises((ValueError, ValidationError)):
            LogSourceEntry.model_validate(bad)


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_user_directory_adds_to_a_map_and_wins_ties(tmp_path: Path) -> None:
    write(tmp_path / "fieldmaps" / "mine.yaml", "name: sigma\nfields:\n    cs-cookie: ocsf:http_request.cookie\n")
    write(tmp_path / "logsources.yaml", "logsources:\n    - {category: webserver, formats: [alb], fieldmap: sigma}\n")
    catalog = FieldCatalog.load([tmp_path])
    assert "cookie" in catalog.sql("sigma", "cs-cookie")
    assert catalog.sql("sigma", "c-ip")  # the bundled fields are still there
    entry = catalog.resolve(LogSource(category="webserver"))
    assert entry is not None and entry.formats == ["alb"]


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("fieldmaps/bad.yaml", "name: sigma\nfields:\n    x: select 1\n"),
        ("fieldmaps/bad.yaml", "name: sigma\nfields: [\n"),
        ("fieldmaps/bad.yaml", "- just\n- a list\n"),
        ("fieldmaps/bad.yaml", "name: sigma\nfields:\n    x: virtual:nope\n"),
        ("logsources.yaml", "logsources: 5\n"),
        ("logsources.yaml", 'logsources:\n    - {fieldmap: x, formats: ["a b"]}\n'),
        ("logsources.yaml", ": : :\n"),
    ],
)
def test_bad_user_files_raise_config_error(tmp_path: Path, name: str, text: str) -> None:
    write(tmp_path / name, text)
    with pytest.raises(ConfigError):
        FieldCatalog.load([tmp_path])


def test_oversized_and_symlinked_user_files(tmp_path: Path) -> None:
    write(tmp_path / "fieldmaps" / "big.yaml", "name: big\nfields: {}\n" + "# padding\n" * 200_000)
    with pytest.raises(ConfigError):
        FieldCatalog.load([tmp_path])
    other = tmp_path / "other"
    target = write(tmp_path / "elsewhere.yaml", "name: linked\nfields:\n    a: raw:b\n")
    (other / "fieldmaps").mkdir(parents=True)
    (other / "fieldmaps" / "linked.yaml").symlink_to(target)
    assert "linked" not in FieldCatalog.load([other]).maps


def test_a_missing_user_directory_is_ignored(tmp_path: Path) -> None:
    assert FieldCatalog.load([tmp_path / "does-not-exist"]).maps.keys() >= {"sigma"}


def test_rule_spec_helper_builds_a_valid_rule() -> None:
    assert spec().id.startswith("local:")


def test_relation_sql_cuts_family_queries_and_leaves_events_alone() -> None:
    from gva.rules.fields import relation_sql

    assert relation_sql("events") == "SELECT * FROM events"
    assert "LIMIT 3" in relation_sql("dns", 3)
    assert "LIMIT ?" not in relation_sql("web", 3)
