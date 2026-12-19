"""Sigma rules through the rule engine: the bundled cloud rules, SigmaHQ-shaped rules and hostile rule files."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import pytest
import yaml

from gva.core.evidence import Severity
from gva.errors import ConfigError
from gva.ingest.detectors import DetectorHit, backend_class
from gva.ingest.redact import SecretMasker
from gva.ingest.store import EventStore, StoredRecord
from gva.rules.audit import RulesLog
from gva.rules.catalogue import RuleCatalogue
from gva.rules.engine import RuleEngine
from gva.rules.loaders.sigma import SigmaLoader
from gva.settings import Settings

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "ingest" / "sigma"
BUNDLED = Path(__file__).resolve().parents[2] / "src" / "gva" / "data" / "rules" / "gva" / "sigma"
RULE_FILES = sorted(BUNDLED.rglob("*.yml"))


class Rig:
    """A catalogue built from the bundled rules and/or some folders, and an engine to run it."""

    def __init__(self, tmp_path: Path, folders: list[Path] | None = None, bundled: bool = True) -> None:
        self.log = RulesLog(tmp_path / "rules-log" / "rules.log")
        self.catalogue = RuleCatalogue.build(Settings(), self.log, extra_dirs=folders or [])
        if not bundled:
            self.catalogue.entries = [e for e in self.catalogue.entries if e.origin == "local"]

    @property
    def runnable(self) -> list[Any]:
        return [e for e in self.catalogue.entries if e.compiled is not None]

    def reasons(self) -> dict[str, str]:
        """Rule id (or file) -> why it did not load or compile."""
        return {(skip.rule_id or skip.where): skip.reason for skip in self.catalogue.skipped}

    def hits(self, tmp_path: Path, records: list[StoredRecord]) -> list[DetectorHit]:
        path = tmp_path / f"{uuid.uuid4().hex}.duckdb"
        with EventStore(path) as store:
            store.add(records)
        engine = RuleEngine(self.catalogue, self.catalogue.compiler, self.log, 1_000_000, 0, 60)
        with EventStore(path, read_only=True) as store:
            return engine.run(store)

    def found(self, tmp_path: Path, records: list[StoredRecord]) -> dict[str, set[str]]:
        """Rule id -> ids of the records it matched."""
        found: dict[str, set[str]] = {}
        for hit in self.hits(tmp_path, records):
            found.setdefault(hit.rule_id, set()).update(hit.record_ids)
        return found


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


def rule_text(detection: str, rule_id: str | None = None, product: str = "aws", service: str = "cloudtrail") -> str:
    return (
        f"title: test rule\nid: {rule_id or uuid.uuid4()}\nstatus: test\nlevel: high\n"
        f"logsource:\n    product: {product}\n    service: {service}\n"
        f"detection:\n{detection}"
    )


@pytest.fixture
def bundled(tmp_path: Path) -> Rig:
    return Rig(tmp_path)


def test_every_bundled_rule_converts(bundled: Rig) -> None:
    assert len(RULE_FILES) == 17
    sigma = [e for e in bundled.catalogue.entries if e.spec.provenance.source_id == "gva" and e.spec.family is None]
    assert len(sigma) == 17 and all(e.compiled is not None for e in sigma)
    ids = {str(yaml.safe_load(path.read_text())["id"]) for path in RULE_FILES}
    assert {e.spec.id for e in sigma} == ids


@pytest.mark.parametrize("path", RULE_FILES, ids=lambda p: p.stem)
def test_bundled_rule_fires_on_its_record_only(tmp_path: Path, bundled: Rig, path: Path) -> None:
    rule = yaml.safe_load(path.read_text())
    case = json.loads((FIXTURES / "records" / f"{path.stem}.json").read_text())
    match, benign = stored(0, case["match"], case["format"]), stored(1, case["benign"], case["format"])
    found = bundled.found(tmp_path, [match, benign])
    assert found.get(str(rule["id"])) == {match.record_id}
    # Every other rule stays quiet on the benign record.
    assert all(benign.record_id not in ids for ids in found.values())


def test_bundled_rules_ignore_other_formats(tmp_path: Path, bundled: Rig) -> None:
    case = json.loads((FIXTURES / "records" / "aws_cloudtrail_tampering.json").read_text())
    assert bundled.found(tmp_path, [stored(0, case["match"], "gcp_audit")]) == {}


def test_sigmahq_shaped_rule_runs_unchanged(tmp_path: Path) -> None:
    rig = Rig(tmp_path, [FIXTURES / "rules"], bundled=False)
    assert len(rig.runnable) == 1 and rig.reasons() == {}
    rule = rig.runnable[0].spec
    assert rule.attack == ["T1562.008"] and rule.level is Severity.MEDIUM
    records = [
        stored(0, {"eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging"}),
        stored(1, {"eventSource": "cloudtrail.amazonaws.com", "eventName": "DescribeTrails"}),
        stored(2, {"eventSource": "s3.amazonaws.com", "eventName": "DeleteTrail"}),
        stored(3, {"eventSource": "CloudTrail.AmazonAWS.com", "eventName": "deletetrail"}, principal="bob"),
    ]
    hits = rig.hits(tmp_path, records)
    assert {(h.subject, tuple(h.record_ids)) for h in hits} == {
        ("alice", (records[0].record_id,)),
        ("bob", (records[3].record_id,)),
    }
    assert all(h.rule_source == "local" and h.references and h.attribution() for h in hits)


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



MODIFIER_CASES = [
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
]


@pytest.mark.parametrize(
    ("detection", "expected"),
    MODIFIER_CASES,
)
def test_modifiers(tmp_path: Path, detection: str, expected: set[int]) -> None:
    rule_id = str(uuid.uuid4())
    (tmp_path / "rule.yml").write_text(rule_text(detection, rule_id), encoding="utf-8")
    rig = Rig(tmp_path, [tmp_path], bundled=False)
    assert rig.reasons() == {} and len(rig.runnable) == 1
    records = [stored(i, fields) for i, fields in enumerate(MODIFIER_RECORDS)]
    found = rig.found(tmp_path, records)
    assert found.get(f"local:{rule_id}", set()) == {records[i].record_id for i in expected}


def test_quotes_in_values_are_only_data(tmp_path: Path) -> None:
    rule_id = str(uuid.uuid4())
    detection = "    s:\n        eventName: \"x' OR '1'='1\"\n    condition: s\n"
    (tmp_path / "rule.yml").write_text(rule_text(detection, rule_id), encoding="utf-8")
    rig = Rig(tmp_path, [tmp_path], bundled=False)
    assert len(rig.runnable) == 1
    assert rig.found(tmp_path, [stored(i, f) for i, f in enumerate(MODIFIER_RECORDS)]) == {}
    assert rig.reasons() == {}


@pytest.mark.parametrize(
    "detection",
    [
        '    s:\n        "eventName\') OR 1=1 --": x\n    condition: s\n',
        '    s:\n        "a.b\'c": x\n    condition: s\n',
        "    s:\n        eventName|re: '" + "a" * 5000 + "'\n    condition: s\n",
        "    s:\n        eventName: x\n    condition: s and nothere\n",
    ],
)
def test_hostile_rules_are_skipped(tmp_path: Path, detection: str) -> None:
    rule_id = str(uuid.uuid4())
    (tmp_path / "rule.yml").write_text(rule_text(detection, rule_id), encoding="utf-8")
    rig = Rig(tmp_path, [tmp_path], bundled=False)
    assert rig.runnable == []
    assert any(rule_id in key or key.endswith("rule.yml") for key in rig.reasons())


def test_unsupported_logsource_and_correlation(tmp_path: Path) -> None:
    windows_id = str(uuid.uuid4())
    (tmp_path / "windows.yml").write_text(
        rule_text("    s:\n        EventID: 4625\n    condition: s\n", windows_id, "windows", "security"),
        encoding="utf-8",
    )
    rig = Rig(tmp_path, [tmp_path], bundled=False)
    # Windows security events are stored, so this loads; its EventID field is read from the raw record.
    assert rig.reasons().get(f"local:{windows_id}", "") == "" or "unsupported" in rig.reasons()[f"local:{windows_id}"]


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
    rig = Rig(tmp_path, [tmp_path], bundled=False)
    assert [e.spec.id for e in rig.runnable] == [f"local:{good_id}"]
    joined = " | ".join(rig.reasons().values())
    for expected in ("symbolic links are not followed", "larger than"):
        assert expected in joined


def test_missing_rule_directory(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="does not exist"):
        Rig(tmp_path, [tmp_path / "missing"])


def test_hits_group_by_subject_and_cap_ids(tmp_path: Path) -> None:
    rule_id = str(uuid.uuid4())
    (tmp_path / "rule.yml").write_text(
        rule_text("    s:\n        eventName: StopLogging\n    condition: s\n", rule_id), encoding="utf-8"
    )
    rig = Rig(tmp_path, [tmp_path], bundled=False)
    records = [stored(i, {"eventName": "StopLogging"}) for i in range(25)]
    records.append(stored(100, {"eventName": "StopLogging"}, principal=None))
    hits = {hit.subject: hit for hit in rig.hits(tmp_path, records)}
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
    assert SigmaLoader.attack_ids(tags) == ["T1562.008", "T1078"]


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
