"""Built-in formats: every fixture is recognised as its own format and maps to valid OCSF events."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from gva.ingest.fingerprints import FormatRegistry, Sample
from gva.ingest.formats import BUILTIN_SPECS, builtin_spec
from gva.ingest.mapping import MappedRecord, lookup

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "ingest"

# fixture file -> (format, event classes its records may map to)
CASES: dict[str, tuple[str, set[int]]] = {
    "cloudtrail/good.json": ("cloudtrail", {3001, 3002, 6003}),
    "vpc_flow/good.log": ("vpc_flow", {4001}),
    "vpc_flow/custom_v5.log": ("vpc_flow", {4001}),
    "alb/good.log": ("alb", {4002}),
    "elb_classic/good.log": ("elb_classic", {4002}),
    "cloudfront/E2EXAMPLE.2026-12-16-08.a1b2c3d4": ("cloudfront", {4002}),
    "s3_access/good.log": ("s3_access", {6003}),
    "aws_waf/aws-waf-logs-good.json": ("aws_waf", {4002}),
    "route53_resolver/vpcdnsquerylogs-good.json": ("route53_resolver", {4003}),
    "guardduty/GuardDuty-good.json": ("guardduty", {2004}),
    "gcp_audit/cloudaudit.googleapis.com-activity.json": ("gcp_audit", {6003}),
    "gcp_vpc_flow/vpc_flows-good.json": ("gcp_vpc_flow", {4001}),
    "azure_activity/insights-activity-logs-good.json": ("azure_activity", {6003}),
    "azure_activity/insights-activity-logs-lines.json": ("azure_activity", {6003}),
    "entra_signin/insights-logs-signinlogs-good.json": ("entra_signin", {3002}),
    "azure_nsg_flow/insights-logs-networksecuritygroupflowevent-good.json": ("azure_nsg_flow", {4001}),
    "azure_vnet_flow/insights-logs-flowlogflowevent-good.json": ("azure_vnet_flow", {4001}),
    "zeek_tsv/conn.log": ("zeek_tsv", {4001}),
    "zeek_json/dns.json": ("zeek_json", {4003}),
    "suricata_eve/eve.json": ("suricata_eve", {2004, 4002, 4003}),
    "syslog/auth.log": ("syslog", {0, 3002}),
    "web_access/access.log": ("web_access", {4002}),
    "windows_json/security.json": ("windows_json", {1007, 3002}),
    "firewall_kv/kern.log": ("firewall_kv", {4001}),
    "web_error/error.log": ("web_error", {0}),
    "json_app/app.jsonl": ("json_app", {0}),
}


def sample_for(relative: str) -> Sample:
    data = (FIXTURES / relative).read_bytes()
    if data.startswith(b"ElfFile"):
        return Sample(key=relative, binary_magic=data[:16])
    return Sample(key=relative, head=data.decode("utf-8", errors="replace")[: 64 * 1024])


def map_file(relative: str, name: str) -> list[MappedRecord]:
    compiled = FormatRegistry.default().compiled(name)
    parser = compiled.parser()
    text = (FIXTURES / relative).read_text(encoding="utf-8")
    return [compiled.map(record, 2026) for record in parser.parse(text)]


def event_of(mapped: list[MappedRecord], **match: Any) -> dict[str, Any]:
    for item in mapped:
        if item.event is None:
            continue
        dumped = item.event.model_dump(mode="json", by_alias=True, exclude_none=True)
        if all(lookup(dumped, path.replace("__", ".")) == value for path, value in match.items()):
            return dumped
    raise AssertionError(f"no event with {match}")


def test_there_are_25_builtin_formats_with_unique_names() -> None:
    names = [spec.name for spec in BUILTIN_SPECS]
    assert len(names) == 25 == len(set(names))
    assert all(spec.origin == "builtin" for spec in BUILTIN_SPECS)
    assert builtin_spec("cloudtrail").parser.records_path == "Records"
    with pytest.raises(KeyError):
        builtin_spec("nope")


def test_every_builtin_format_has_a_fixture() -> None:
    covered = {name for name, _ in CASES.values()} | {"windows_evtx"}
    assert covered == {spec.name for spec in BUILTIN_SPECS}


@pytest.mark.parametrize("relative", sorted(CASES))
def test_each_fixture_detected_as_its_format(relative: str) -> None:
    detection = FormatRegistry.default().detect(sample_for(relative))
    assert detection.spec is not None, detection.reasons
    assert detection.spec.name == CASES[relative][0]
    assert detection.confidence >= 0.8


@pytest.mark.parametrize("relative", sorted(CASES))
def test_each_fixture_maps_to_valid_ocsf(relative: str) -> None:
    name, classes = CASES[relative]
    mapped = map_file(relative, name)
    assert mapped
    events = [m.event for m in mapped if m.event is not None]
    assert len(events) / len(mapped) >= 0.95, [m.error for m in mapped if m.event is None]
    assert {event.class_uid for event in events} <= classes
    for event in events:
        assert event.metadata.version == "1.1.0"
        assert event.type_uid == event.class_uid * 100 + event.activity_id


def test_evtx_fixture_detected_by_magic() -> None:
    detection = FormatRegistry.default().detect(sample_for("windows_evtx/Security.evtx"))
    assert detection.spec is not None and detection.spec.name == "windows_evtx"
    assert detection.confidence == 1.0


def test_cloudtrail_spot_values() -> None:
    mapped = map_file("cloudtrail/good.json", "cloudtrail")
    event = event_of(mapped, api__operation="StopLogging")
    assert event["actor"]["user"]["uid"] == "arn:aws:iam::111122223333:user/bob"
    assert event["cloud"]["region"] == "us-east-1"
    assert event["api"]["service"]["name"] == "cloudtrail.amazonaws.com"
    login = event_of(mapped, class_uid=3002)
    assert login["is_mfa"] is False and login["status"] == "Success"
    assert event_of(mapped, api__operation="AttachUserPolicy")["class_uid"] == 3001
    denied = next(m for m in mapped if m.index["operation"] == "GetObject")
    assert denied.index["error_code"] == "AccessDenied"
    assert denied.index["principal"] == "arn:aws:iam::111122223333:user/carol"


def test_vpc_flow_spot_values() -> None:
    event = event_of(map_file("vpc_flow/good.log", "vpc_flow"), src_endpoint__port=49152)
    assert event["src_endpoint"]["ip"] == "10.0.1.5"
    assert event["traffic"]["bytes"] == 840
    assert event["action"] == "ACCEPT"


def test_vpc_flow_custom_header_order() -> None:
    mapped = map_file("vpc_flow/custom_v5.log", "vpc_flow")
    event = event_of(mapped, dst_endpoint__port=22)
    assert event["src_endpoint"]["ip"] == "203.0.113.50"
    assert event["connection_info"]["direction"] == "ingress"
    assert event["cloud"]["region"] == "us-east-1"
    assert mapped[0].index["region"] == "us-east-1"


def test_route53_and_entra_spot_values() -> None:
    dns = event_of(map_file("route53_resolver/vpcdnsquerylogs-good.json", "route53_resolver"), rcode="NXDOMAIN")
    assert dns["query"]["hostname"] == "c2.badexample.net."
    entra = map_file("entra_signin/insights-logs-signinlogs-good.json", "entra_signin")
    failed = event_of(entra, status="50126")
    assert failed["user"]["name"] == "bob@contoso.com"
    assert event_of(entra, status="0", is_mfa=False)["user"]["name"] == "alice@contoso.com"
    assert [m.index["error_code"] for m in entra] == [None, "50126", None]


def test_nsg_and_vnet_both_first_class() -> None:
    nsg = map_file("azure_nsg_flow/insights-logs-networksecuritygroupflowevent-good.json", "azure_nsg_flow")
    assert len(nsg) == 3
    denied = event_of(nsg, dst_endpoint__port=22)
    assert denied["action"] == "denied" and denied["connection_info"]["protocol_name"] == "tcp"
    assert denied["connection_info"]["direction"] == "inbound"
    vnet = map_file("azure_vnet_flow/insights-logs-flowlogflowevent-good.json", "azure_vnet_flow")
    assert len(vnet) == 2
    assert event_of(vnet, traffic__bytes=750)["connection_info"]["direction"] == "outbound"


def test_gcp_audit_permission_denied_indexed() -> None:
    mapped = map_file("gcp_audit/cloudaudit.googleapis.com-activity.json", "gcp_audit")
    assert [m.index["error_code"] for m in mapped] == [None, None, "7"]
    assert mapped[0].index["operation"] == "google.logging.v2.ConfigServiceV2.DeleteSink"
    assert mapped[0].index["principal"] == "alice@example.com"


def test_syslog_classes_and_years() -> None:
    mapped = map_file("syslog/auth.log", "syslog")
    assert [m.event.class_uid for m in mapped if m.event] == [3002, 3002, 0, 0]
    assert mapped[0].index["operation"] == "sshd"


def test_bad_timestamps_kept_raw_and_counted() -> None:
    mapped = map_file("cloudtrail/hostile.json", "cloudtrail")
    assert len(mapped) == 5
    bad = [m for m in mapped if m.event is None]
    assert len(bad) == 3 and all(m.time_invalid for m in bad)
    good = [m for m in mapped if m.event is not None]
    assert {m.index["operation"] for m in good} == {"DescribeRegions", "ListBuckets"}


def test_hostile_fixture_does_not_crash() -> None:
    registry = FormatRegistry.default()
    for relative, name in (
        ("cloudtrail/hostile.json", "cloudtrail"),
        ("vpc_flow/hostile.log", "vpc_flow"),
        ("syslog/hostile.log", "syslog"),
    ):
        detection = registry.detect(sample_for(relative))
        assert detection.spec is not None and detection.spec.name == name
        mapped = map_file(relative, name)
        assert any(m.event is not None for m in mapped)
    huge = '{"Records": [{"eventTime": "2026-12-16T08:00:00Z", "eventName": "X", "eventSource": "s", "userAgent": "'
    huge += "u" * (1024 * 1024) + '"}]}'
    compiled = registry.compiled("cloudtrail")
    records = list(compiled.parser().parse(huge))
    event = compiled.map(records[0], 2026).event
    assert event is not None and event.raw_data is not None and len(event.raw_data) < 70_000


def test_vpc_hostile_lines_counted() -> None:
    compiled = FormatRegistry.default().compiled("vpc_flow")
    parser = compiled.parser()
    records = list(parser.parse((FIXTURES / "vpc_flow/hostile.log").read_text(encoding="utf-8")))
    assert parser.errors == 1 and len(records) == 5
    mapped = [compiled.map(r, 2026) for r in records]
    assert sum(1 for m in mapped if m.event is not None) >= 2
    assert any(m.time_invalid for m in mapped)
