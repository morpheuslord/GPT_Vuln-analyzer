"""Sigma rules on the event store: bundled rules, SigmaHQ-shaped rules, modifiers and hostile rules."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import pytest
import yaml

from gva.core.evidence import Severity
from gva.errors import ConfigError
from gva.ingest.detectors import SigmaDetector, backend_class
from gva.ingest.redact import SecretMasker
from gva.ingest.store import EventStore, StoredRecord

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "ingest" / "sigma"
BUNDLED = Path(__file__).resolve().parents[2] / "src" / "gva" / "data" / "rules" / "gva" / "sigma"
RULE_FILES = sorted(BUNDLED.rglob("*.yml"))


def stored(
    index: int, fields: dict[str, Any], fmt: str = "cloudtrail", principal: str | None = "alice"
) -> StoredRecord:
    """A record as the ingest tool stores it: raw is the masked parsed record."""
    return StoredRecord(
        record_id=StoredRecord.make_id("mem://sigma", index),
        object_uri="mem://sigma",
        format=fmt,
        principal=principal,
        raw=json.dumps(SecretMasker().mask_fields(fields)),
    )


def run(tmp_path: Path, detector: SigmaDetector, records: list[StoredRecord]) -> dict[str, set[str]]:
    """Rule id -> ids of the records it matched."""
    path = tmp_path / f"{uuid.uuid4().hex}.duckdb"
    with EventStore(path) as store:
        store.add(records)
    with EventStore(path, read_only=True) as store:
        hits = detector.run(store)
    found: dict[str, set[str]] = {}
    for hit in hits:
        found.setdefault(hit.rule_id, set()).update(hit.record_ids)
    return found


def rule_text(detection: str, rule_id: str | None = None, product: str = "aws", service: str = "cloudtrail") -> str:
    return (
        f"title: test rule\nid: {rule_id or uuid.uuid4()}\nstatus: test\nlevel: high\n"
        f"logsource:\n    product: {product}\n    service: {service}\n"
        f"detection:\n{detection}"
    )


@pytest.fixture(scope="module")
def bundled() -> SigmaDetector:
    return SigmaDetector()


def test_every_bundled_rule_converts(bundled: SigmaDetector) -> None:
    assert len(RULE_FILES) == 17
    assert bundled.skipped == {}
    assert bundled.rules_loaded == 17
    ids = {str(yaml.safe_load(path.read_text())["id"]) for path in RULE_FILES}
    assert {rule.rule_id for rule in bundled.rules} == ids


@pytest.mark.parametrize("path", RULE_FILES, ids=lambda p: p.stem)
def test_bundled_rule_fires_on_its_record_only(tmp_path: Path, bundled: SigmaDetector, path: Path) -> None:
    rule = yaml.safe_load(path.read_text())
    case = json.loads((FIXTURES / "records" / f"{path.stem}.json").read_text())
    match, benign = stored(0, case["match"], case["format"]), stored(1, case["benign"], case["format"])
    found = run(tmp_path, bundled, [match, benign])
    assert found.get(str(rule["id"])) == {match.record_id}
    # Every other rule stays quiet on the benign record.
    assert all(benign.record_id not in ids for ids in found.values())


def test_bundled_rules_ignore_other_formats(tmp_path: Path, bundled: SigmaDetector) -> None:
    case = json.loads((FIXTURES / "records" / "aws_cloudtrail_tampering.json").read_text())
    assert run(tmp_path, bundled, [stored(0, case["match"], "gcp_audit")]) == {}


def test_sigmahq_shaped_rule_runs_unchanged(tmp_path: Path) -> None:
    detector = SigmaDetector([FIXTURES / "rules"], include_bundled=False)
    assert detector.rules_loaded == 1 and detector.skipped == {}
    rule = detector.rules[0]
    assert rule.attack == ["T1562.008"] and rule.severity is Severity.MEDIUM and rule.version == "2026-12-16"
    records = [
        stored(0, {"eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging"}),
        stored(1, {"eventSource": "cloudtrail.amazonaws.com", "eventName": "DescribeTrails"}),
        stored(2, {"eventSource": "s3.amazonaws.com", "eventName": "DeleteTrail"}),
        stored(3, {"eventSource": "CloudTrail.AmazonAWS.com", "eventName": "deletetrail"}, principal="bob"),
    ]
    path = tmp_path / "s.duckdb"
    with EventStore(path) as store:
        store.add(records)
    with EventStore(path, read_only=True) as store:
        hits = detector.run(store)
    assert {(h.subject, tuple(h.record_ids)) for h in hits} == {
        ("alice", (records[0].record_id,)),
        ("bob", (records[3].record_id,)),
    }
    assert all(h.rule_source == "sigma" and h.references for h in hits)


MODIFIER_RECORDS = [
    {
        "eventName": "DeleteBucketPolicy",
        "sourceIPAddress": "10.1.2.3",
        "requestParameters": {"bucketName": "Prod_Logs%"},
        "count": 7,
        "readOnly": False,
    },
    {
        "eventName": "GetObject",
        "sourceIPAddress": "198.51.100.7",
        "requestParameters": {"bucketName": "prodXlogsY"},
        "count": 2,
        "readOnly": True,
    },
]


@pytest.mark.parametrize(
    ("detection", "expected"),
    [
        ("    s:\n        eventName|contains: bucket\n    condition: s\n", {0}),
        ("    s:\n        eventName|startswith: get\n    condition: s\n", {1}),
        ("    s:\n        eventName|endswith: POLICY\n    condition: s\n", {0}),
        ("    s:\n        eventName|cased: getobject\n    condition: s\n", set()),
        ("    s:\n        eventName|cased: GetObject\n    condition: s\n", {1}),
        ("    s:\n        eventName|re: '^Delete.*Policy$'\n    condition: s\n", {0}),
        ("    s:\n        sourceIPAddress|cidr: 10.0.0.0/8\n    condition: s\n", {0}),
        ("    s:\n        count|gt: 5\n    condition: s\n", {0}),
        ("    s:\n        count: 2\n    condition: s\n", {1}),
        ("    s:\n        readOnly: true\n    condition: s\n", {1}),
        ("    s:\n        requestParameters.bucketName: 'Prod_Logs%'\n    condition: s\n", {0}),
        ("    s:\n        eventName: 'G?tObj*'\n    condition: s\n", {1}),
        ("    s:\n        eventName: GetObject\n    condition: not s\n", {0}),
        ("    s:\n        missing|exists: true\n    condition: s\n", set()),
        ("    s:\n        count|exists: true\n    condition: s\n", {0, 1}),
        ("    s:\n        eventName: null\n    condition: s\n", set()),
        ("    keywords:\n        - prodxlogs\n    condition: keywords\n", {1}),
        (
            "    s:\n        eventName:\n            - GetObject\n            - DeleteBucketPolicy\n    condition: s\n",
            {0, 1},
        ),
        ("    a:\n        count: 7\n    b:\n        readOnly: false\n    condition: a and b\n", {0}),
        ("    a:\n        count: 7\n    b:\n        count: 2\n    condition: 1 of them\n", {0, 1}),
    ],
)
def test_modifiers(tmp_path: Path, detection: str, expected: set[int]) -> None:
    rule_id = str(uuid.uuid4())
    (tmp_path / "rule.yml").write_text(rule_text(detection, rule_id), encoding="utf-8")
    detector = SigmaDetector([tmp_path], include_bundled=False)
    assert detector.skipped == {} and detector.rules_loaded == 1
    records = [stored(i, fields) for i, fields in enumerate(MODIFIER_RECORDS)]
    found = run(tmp_path, detector, records)
    assert found.get(rule_id, set()) == {records[i].record_id for i in expected}


def test_quotes_in_values_are_only_data(tmp_path: Path) -> None:
    rule_id = str(uuid.uuid4())
    detection = "    s:\n        eventName: \"x' OR '1'='1\"\n    condition: s\n"
    (tmp_path / "rule.yml").write_text(rule_text(detection, rule_id), encoding="utf-8")
    detector = SigmaDetector([tmp_path], include_bundled=False)
    assert detector.rules_loaded == 1
    assert run(tmp_path, detector, [stored(i, f) for i, f in enumerate(MODIFIER_RECORDS)]) == {}
    assert detector.skipped == {}


@pytest.mark.parametrize(
    ("detection", "reason"),
    [
        ('    s:\n        "eventName\') OR 1=1 --": x\n    condition: s\n', "conversion error"),
        ('    s:\n        "a.b\'c": x\n    condition: s\n', "conversion error"),
        ("    s:\n        eventName|re: '" + "a" * 5000 + "'\n    condition: s\n", "conversion error"),
        ("    s:\n        eventName: x\n    condition: s and nothere\n", ""),
    ],
)
def test_hostile_rules_are_skipped(tmp_path: Path, detection: str, reason: str) -> None:
    rule_id = str(uuid.uuid4())
    (tmp_path / "rule.yml").write_text(rule_text(detection, rule_id), encoding="utf-8")
    detector = SigmaDetector([tmp_path], include_bundled=False)
    assert detector.rules_loaded == 0
    assert rule_id in detector.skipped and reason in detector.skipped[rule_id]


def test_unsupported_logsource_and_correlation(tmp_path: Path) -> None:
    windows_id = str(uuid.uuid4())
    (tmp_path / "windows.yml").write_text(
        rule_text("    s:\n        EventID: 4625\n    condition: s\n", windows_id, "windows", "security"),
        encoding="utf-8",
    )
    base = rule_text("    s:\n        eventName: ConsoleLogin\n    condition: s\n").replace(
        "title: test rule\n", "title: failed sign-in\nname: failed_console_login\n"
    )
    correlation = (
        "title: many failed sign-ins\nid: " + str(uuid.uuid4()) + "\nstatus: test\n"
        "correlation:\n    type: event_count\n    rules:\n        - failed_console_login\n"
        "    group-by:\n        - sourceIPAddress\n    timespan: 5m\n    condition:\n        gte: 10\n"
    )
    (tmp_path / "correlation.yml").write_text(base + "\n---\n" + correlation, encoding="utf-8")
    detector = SigmaDetector([tmp_path], include_bundled=False)
    assert "unsupported logsource windows/security" in detector.skipped[windows_id]
    assert any("correlation" in key or "correlation" in reason for key, reason in detector.skipped.items())


def test_broken_files_are_skipped_not_fatal(tmp_path: Path) -> None:
    (tmp_path / "broken.yml").write_text("title: [unclosed\n", encoding="utf-8")
    (tmp_path / "bomb.yaml").write_text("a: &a [x, x]\nb: [*a, *a]\n", encoding="utf-8")
    (tmp_path / "list.yml").write_text("- 1\n- 2\n", encoding="utf-8")
    (tmp_path / "huge.yml").write_text("#" * (1024 * 1024 + 10), encoding="utf-8")
    (tmp_path / "notes.txt").write_text("not a rule", encoding="utf-8")
    nested = tmp_path / "nested"
    nested.mkdir()
    good_id = str(uuid.uuid4())
    (nested / "good.yml").write_text(
        rule_text("    s:\n        eventName: x\n    condition: s\n", good_id), encoding="utf-8"
    )
    outside = tmp_path.parent / f"{tmp_path.name}-outside.yml"
    outside.write_text(rule_text("    s:\n        eventName: y\n    condition: s\n"), encoding="utf-8")
    (tmp_path / "link.yml").symlink_to(outside)
    detector = SigmaDetector([tmp_path], include_bundled=False)
    assert [rule.rule_id for rule in detector.rules] == [good_id]
    assert "not valid YAML" in detector.skipped["broken.yml"]
    assert "anchors" in detector.skipped["bomb.yaml"]
    assert detector.skipped["huge.yml"] == "rule file too large"
    assert detector.skipped["link.yml"] == "symbolic links are not followed"
    assert detector.skipped["list.yml"].startswith("not a Sigma rule file")


def test_missing_rule_directory(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="does not exist"):
        SigmaDetector([tmp_path / "missing"])


def test_hits_group_by_subject_and_cap_ids(tmp_path: Path) -> None:
    rule_id = str(uuid.uuid4())
    (tmp_path / "rule.yml").write_text(
        rule_text("    s:\n        eventName: StopLogging\n    condition: s\n", rule_id), encoding="utf-8"
    )
    detector = SigmaDetector([tmp_path], include_bundled=False)
    records = [stored(i, {"eventName": "StopLogging"}) for i in range(25)]
    records.append(stored(100, {"eventName": "StopLogging"}, principal=None))
    path = tmp_path / "s.duckdb"
    with EventStore(path) as store:
        store.add(records)
    with EventStore(path, read_only=True) as store:
        hits = {hit.subject: hit for hit in detector.run(store)}
    assert set(hits) == {"alice", "(unknown)"}
    assert len(hits["alice"].record_ids) == 20 and hits["alice"].total_records == 25
    assert hits["alice"].severity is Severity.HIGH


def test_attack_ids() -> None:
    tags = [
        "attack.t1562.008",
        "attack.defense-evasion",
        "attack.T1078",
        "car.2016-04-005",
        "attack.t1",
        "attack.t1562.008",
    ]
    assert SigmaDetector.attack_ids(tags) == ["T1562.008", "T1078"]


def test_backend_escapes_fields_and_patterns() -> None:
    from sigma.exceptions import SigmaValueError
    from sigma.types import SigmaString

    backend = backend_class()()
    assert backend.escape_and_quote_field("a.b") == 'json_extract_string(raw, \'$."a"."b"\')'
    for bad in ("", "a..b", "a'b", 'a"b', "a]b", "x" * 200):
        with pytest.raises(SigmaValueError):
            backend.escape_and_quote_field(bad)
    assert backend.like_pattern(SigmaString("50%_off*")) == "'50\\%\\_off%'"
    assert backend.literal("it's") == "'it''s'"
    with pytest.raises(SigmaValueError):
        backend.literal("nul\x00byte")
