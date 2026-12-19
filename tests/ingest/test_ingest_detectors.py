"""The stateful detectors: error bursts, logging gaps and first-seen values."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from gva.core.evidence import Severity
from gva.errors import ConfigError
from gva.ingest.detectors import (
    Detector,
    DetectorHit,
    ErrorBurstDetector,
    FirstSeenDetector,
    LoggingGapDetector,
    read_only_operation,
)
from gva.ingest.store import BaselineStore, EventStore, StoredRecord

START = datetime(2026, 12, 16, 8, 0, tzinfo=UTC)


class Records:
    """Builds stored records with fresh ids."""

    def __init__(self) -> None:
        self.count = 0

    def make(self, seconds: float | None, **values: object) -> StoredRecord:
        self.count += 1
        base: dict[str, object] = {
            "record_id": StoredRecord.make_id("mem://detectors", self.count),
            "object_uri": "mem://detectors",
            "format": "cloudtrail",
            "time": None if seconds is None else START + timedelta(seconds=seconds),
            "principal": "alice",
            "operation": "GetObject",
            "src_ip": "198.51.100.7",
            "region": "us-east-1",
        }
        base.update(values)
        return StoredRecord.model_validate(base)


def run(tmp_path: Path, detector: Detector, records: list[StoredRecord]) -> list[DetectorHit]:
    path = tmp_path / f"{uuid.uuid4().hex}.duckdb"
    with EventStore(path) as store:
        store.add(records)
    with EventStore(path, read_only=True) as store:
        return detector.run(store)


def denied(
    records: Records, count: int, every: float, principal: str = "alice", start: float = 0
) -> list[StoredRecord]:
    return [
        records.make(start + i * every, principal=principal, error_code="AccessDenied", operation="GetObject")
        for i in range(count)
    ]


# -- error bursts --------------------------------------------------------------------------


def test_error_burst_medium_and_high(tmp_path: Path) -> None:
    records = Records()
    data = [
        *denied(records, 12, 10, "alice"),
        *denied(records, 60, 2, "bob"),
        *denied(records, 30, 600, "carol"),  # one every ten minutes: never a burst
        *denied(records, 20, 1, None),  # type: ignore[arg-type]
        *[records.make(i, principal="dave") for i in range(40)],  # successes do not count
    ]
    hits = {hit.subject: hit for hit in run(tmp_path, ErrorBurstDetector(), data)}
    assert set(hits) == {"alice", "bob"}
    assert hits["alice"].severity is Severity.MEDIUM and hits["alice"].total_records == 12
    assert len(hits["alice"].record_ids) == 12 and not hits["alice"].exact
    assert hits["bob"].severity is Severity.HIGH and hits["bob"].total_records == 60
    assert len(hits["bob"].record_ids) == 20
    assert hits["bob"].rule_id == "GVA-ING-001" and hits["bob"].attack == ["T1580"]


@pytest.mark.parametrize(
    ("count", "every", "fires"), [(9, 1, False), (10, 1, True), (10, 33.4, False), (10, 33.3, True)]
)
def test_error_burst_window_edges(tmp_path: Path, count: int, every: float, fires: bool) -> None:
    hits = run(tmp_path, ErrorBurstDetector(), denied(Records(), count, every))
    assert bool(hits) is fires


def test_error_burst_counts_other_denial_codes(tmp_path: Path) -> None:
    records = Records()
    codes = ["AccessDeniedException", "UnauthorizedOperation", "AuthorizationFailed", "PERMISSION_DENIED", "Forbidden"]
    data = [records.make(i, error_code=codes[i % len(codes)]) for i in range(10)]
    data.append(records.make(11, error_code="ThrottlingException"))
    hits = run(tmp_path, ErrorBurstDetector(), data)
    assert len(hits) == 1 and hits[0].total_records == 10


@pytest.mark.parametrize(("window", "medium", "high"), [(0, 10, 50), (300, 0, 50), (300, 10, 5)])
def test_error_burst_refuses_bad_settings(window: int, medium: int, high: int) -> None:
    with pytest.raises(ConfigError):
        ErrorBurstDetector(window, medium, high)


def test_error_burst_on_empty_store(tmp_path: Path) -> None:
    assert run(tmp_path, ErrorBurstDetector(), []) == []


# -- logging gaps --------------------------------------------------------------------------


def test_logging_gap(tmp_path: Path) -> None:
    records = Records()
    stopped = records.make(0, principal="bob", operation="StopLogging")
    restarted_stop = records.make(3600 * 2, principal="carol", operation="stoplogging")
    restart = records.make(3600 * 2 + 1800, principal="carol", operation="StartLogging")
    failed = records.make(10, principal="eve", operation="StopLogging", error_code="AccessDenied")
    early_restart = records.make(3600 * 5 - 60, principal="dave", operation="StartLogging")
    late_stop = records.make(3600 * 5, principal="dave", operation="DeleteTrail")
    sink = records.make(
        None, principal=None, src_ip="203.0.113.9", operation="google.logging.v2.ConfigServiceV2.DeleteSink"
    )
    hits = run(
        tmp_path, LoggingGapDetector(), [stopped, restarted_stop, restart, failed, early_restart, late_stop, sink]
    )
    found = {(hit.subject, hit.severity): hit for hit in hits}
    assert set(found) == {
        ("bob", Severity.HIGH),
        ("carol", Severity.MEDIUM),
        ("dave", Severity.HIGH),
        ("203.0.113.9", Severity.HIGH),
    }
    assert found[("bob", Severity.HIGH)].record_ids == [stopped.record_id]
    assert "turned back on" in found[("carol", Severity.MEDIUM)].title
    assert all(hit.attack == ["T1562.008"] and hit.rule_id == "GVA-ING-002" for hit in hits)


def test_logging_gap_restart_window(tmp_path: Path) -> None:
    records = Records()
    data = [records.make(0, operation="StopLogging"), records.make(120, operation="StartLogging")]
    assert run(tmp_path, LoggingGapDetector(restart_window_s=60), data)[0].severity is Severity.HIGH
    assert run(tmp_path, LoggingGapDetector(restart_window_s=600), data)[0].severity is Severity.MEDIUM
    assert LoggingGapDetector(restart_window_s=-5).restart_window_s == 1


def test_logging_gap_operations_are_lower_case() -> None:
    for tamper, restarts in LoggingGapDetector.RESTARTS.items():
        assert tamper == tamper.lower() and all(op == op.lower() for op in restarts)


# -- first seen ----------------------------------------------------------------------------


def test_first_seen_builds_a_baseline_then_reports_new_values(tmp_path: Path) -> None:
    baseline_path = tmp_path / "baseline.duckdb"
    records = Records()
    first_run = [
        records.make(0, operation="GetObject"),
        records.make(1, operation="PutObject"),
        records.make(2, principal="bob", operation="ListBuckets"),
    ]
    with BaselineStore(baseline_path) as baseline:
        detector = FirstSeenDetector(baseline, "s3://logs/", now=START)
        assert run(tmp_path, detector, first_run) == []
        assert detector.warnings == ["baseline created for s3://logs/"]

    second_run = [
        records.make(10, operation="PutObject"),
        records.make(11, operation="PutBucketPolicy"),
        records.make(12, operation="GetBucketPolicy"),
        records.make(13, region="eu-west-1"),
        records.make(14, principal="carol", operation="DeleteBucket", region="us-east-1"),
    ]
    with BaselineStore(baseline_path) as baseline:
        detector = FirstSeenDetector(baseline, "s3://logs/", now=START + timedelta(days=1))
        hits = run(tmp_path, detector, second_run)
    found = {(hit.rule_id, hit.subject): hit for hit in hits}
    assert set(found) == {("GVA-ING-003", "carol"), ("GVA-ING-004", "alice"), ("GVA-ING-005", "alice")}
    assert "PutBucketPolicy" in found[("GVA-ING-005", "alice")].title
    assert "eu-west-1" in found[("GVA-ING-004", "alice")].title
    assert all(not hit.exact and len(hit.record_ids) == 1 for hit in hits)

    # Once recorded, the same activity is no longer new.
    with BaselineStore(baseline_path) as baseline:
        assert run(tmp_path, FirstSeenDetector(baseline, "s3://logs/"), second_run) == []
        # Another source has its own baseline.
        other = FirstSeenDetector(baseline, "s3://other/")
        assert run(tmp_path, other, second_run) == [] and other.warnings


def test_first_seen_caps_hits(tmp_path: Path) -> None:
    records = Records()
    with BaselineStore(tmp_path / "b.duckdb") as baseline:
        run(tmp_path, FirstSeenDetector(baseline, "src"), [records.make(0)])
        many = [records.make(i, principal=f"user-{i:03d}") for i in range(80)]
        hits = run(tmp_path, FirstSeenDetector(baseline, "src"), many)
    assert len([h for h in hits if h.rule_id == "GVA-ING-003"]) == FirstSeenDetector.MAX_HITS_PER_KIND


@pytest.mark.parametrize(
    ("operation", "read_only"),
    [
        ("GetObject", True),
        ("ListBuckets", True),
        ("DescribeInstances", True),
        ("REST.GET.OBJECT", True),
        ("REST.HEAD.BUCKET", True),
        ("s3:GetObject", True),
        ("Microsoft.Storage/storageAccounts/read", True),
        ("google.iam.admin.v1.ListServiceAccounts", True),
        ("", True),
        ("...", True),
        ("PutObject", False),
        ("DeleteTrail", False),
        ("REST.PUT.OBJECT", False),
        ("google.iam.admin.v1.CreateServiceAccountKey", False),
        ("Microsoft.KeyVault/vaults/delete", False),
    ],
)
def test_read_only_operation(operation: str, read_only: bool) -> None:
    assert read_only_operation(operation) is read_only


def test_subject_and_hit_limits() -> None:
    assert Detector.subject("alice", "1.2.3.4") == "alice"
    assert Detector.subject(None, "1.2.3.4") == "1.2.3.4"
    assert Detector.subject("", None) == "(unknown)"
    with pytest.raises(ValidationError):
        DetectorHit(
            rule_id="x", rule_source="gva", title="t", severity=Severity.LOW, subject="s", record_ids=["r"] * 21
        )
    # The rule source is the id of any rule source now, so a downloaded rule pack can name itself.
    hit = DetectorHit(rule_id="x", rule_source="sigmahq", title="t", severity=Severity.LOW, subject="s")
    assert hit.rule_source == "sigmahq" and hit.attribution() == ""
    credited = hit.model_copy(update={"rule_pack": "SigmaHQ", "rule_author": "Jane", "rule_license": "DRL-1.1"})
    assert credited.attribution() == "Rule: t by Jane, SigmaHQ (DRL-1.1)"
