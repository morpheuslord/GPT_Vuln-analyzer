"""The event store, its fixed query catalogue, the baseline store and run-store retention."""

from __future__ import annotations

import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from gva.errors import ConfigError
from gva.ingest.store import BaselineStore, EventStore, QueryCatalog, StoredRecord, StoreRetention

START = datetime(2026, 12, 16, 8, 0, tzinfo=UTC)


def record(index: int, **values: object) -> StoredRecord:
    base: dict[str, object] = {
        "record_id": StoredRecord.make_id("file:///logs/a.json", index),
        "object_uri": "file:///logs/a.json",
        "format": "cloudtrail",
        "class_uid": 6003,
        "time": START + timedelta(minutes=index),
        "principal": "alice",
        "operation": "GetObject",
        "service": "s3.amazonaws.com",
        "src_ip": "198.51.100.7",
        "region": "us-east-1",
    }
    base.update(values)
    return StoredRecord.model_validate(base)


@pytest.fixture
def store_path(tmp_path: Path) -> Path:
    path = tmp_path / "runs" / "run-1.duckdb"
    with EventStore(path) as store:
        store.add(
            [
                record(0),
                record(1, operation="PutObject", error_code="AccessDenied"),
                record(2, principal="bob", src_ip="203.0.113.9", region="eu-west-1", operation="StopLogging"),
                record(3, principal="bob", region="us-east-1", error_code="AccessDenied"),
                record(4, principal=None, time=None),
            ]
        )
    return path


def test_ids_are_stable_and_distinct() -> None:
    assert StoredRecord.make_id("s3://b/k", 1) == StoredRecord.make_id("s3://b/k", 1)
    assert StoredRecord.make_id("s3://b/k", 1) != StoredRecord.make_id("s3://b/k", 2)
    # The separator keeps "a1" + 1 and "a" + 11 apart.
    assert StoredRecord.make_id("a1", 1) != StoredRecord.make_id("a", 11)


def test_store_files_are_private_and_duplicates_ignored(store_path: Path) -> None:
    assert stat.S_IMODE(store_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(store_path.parent.stat().st_mode) == 0o700
    with EventStore(store_path) as store:
        assert store.add([record(0), record(0)]) == 2
        assert store.count() == 5


def test_read_only_store_refuses_writes(store_path: Path, tmp_path: Path) -> None:
    with EventStore(store_path, read_only=True) as store:
        assert store.count() == 5
        with pytest.raises(ConfigError, match="read-only"):
            store.add([record(9)])
    with pytest.raises(ConfigError, match="does not exist"):
        EventStore(tmp_path / "missing.duckdb", read_only=True)
    closed = EventStore(store_path, read_only=True)
    closed.close()
    closed.close()
    with pytest.raises(ConfigError, match="closed"):
        closed.count()


def test_read_only_reopen(tmp_path: Path) -> None:
    writer = EventStore(tmp_path / "runs" / "run-2.duckdb")
    writer.add(record(i) for i in range(2500))
    reader = writer.read_only()
    try:
        assert reader.count() == 2500 and reader.read_only_mode
    finally:
        reader.close()


def test_rollups(store_path: Path) -> None:
    with EventStore(store_path, read_only=True) as store:
        rollups = {r.principal: r for r in store.rollups()}
        assert set(rollups) == {"alice", "bob"}
        alice, bob = rollups["alice"], rollups["bob"]
        assert (alice.events, alice.errors, alice.operations) == (2, 1, 2)
        assert bob.regions == ["eu-west-1", "us-east-1"] and bob.src_ips == ["198.51.100.7", "203.0.113.9"]
        assert alice.first == START and alice.last == START + timedelta(minutes=1)
        assert alice.first is not None and alice.first.tzinfo is not None
        assert [r.principal for r in store.rollups(["bob"])] == ["bob"]
        assert store.rollups([]) == []
        assert len(store.rollups(limit=-5)) == 1


def test_times_are_stored_as_utc(tmp_path: Path) -> None:
    offset = datetime(2026, 12, 16, 10, 0, tzinfo=UTC).astimezone()
    with EventStore(tmp_path / "s.duckdb") as store:
        store.add([record(0, time=offset)])
        rollup = store.rollups()[0]
    assert rollup.first == datetime(2026, 12, 16, 10, 0, tzinfo=UTC)


def test_query_catalogue(store_path: Path) -> None:
    with EventStore(store_path, read_only=True) as store:
        catalogue = QueryCatalog(store)
        assert set(catalogue.names()) == set(QueryCatalog.QUERIES)
        one = catalogue.run("record", {"record_id": StoredRecord.make_id("file:///logs/a.json", 2)})
        assert one[0]["principal"] == "bob" and one[0]["time"] == "2026-12-16T08:02:00+00:00"
        assert "raw" not in one[0] and "line" not in one[0]
        events = catalogue.run("events_for_principal", {"principal": "alice", "limit": 1})
        assert len(events) == 1 and events[0]["operation"] == "PutObject"
        errors = catalogue.run("errors_for_principal", {"principal": "bob"})
        assert [e["error_code"] for e in errors] == ["AccessDenied"]
        assert len(catalogue.run("events_for_operation", {"operation": "StopLogging"})) == 1
        assert len(catalogue.run("events_from_ip", {"src_ip": "203.0.113.9"})) == 1
        summary = catalogue.run("principal_summary", {"principal": "alice"})
        assert summary[0]["events"] == 2 and summary[0]["first"].startswith("2026-12-16T08:00")
        operations = catalogue.run("operations_for_principal", {"principal": "alice"})
        assert {o["operation"]: o["errors"] for o in operations} == {"GetObject": 0, "PutObject": 1}


@pytest.mark.parametrize(
    ("name", "params", "message"),
    [
        ("drop_table", {"principal": "x"}, "unknown query"),
        ("record", {"record_id": "x", "sql": "DROP TABLE events"}, "takes"),
        ("record", {}, "needs record_id"),
        ("record", {"record_id": 5}, "needs record_id"),
        ("record", {"record_id": ""}, "needs record_id"),
        ("record", {"record_id": "x" * 513}, "needs record_id"),
        ("events_for_principal", {"principal": "a", "limit": 0}, "limit"),
        ("events_for_principal", {"principal": "a", "limit": 51}, "limit"),
        ("events_for_principal", {"principal": "a", "limit": True}, "limit"),
        ("events_for_principal", {"principal": "a", "limit": "5"}, "limit"),
    ],
)
def test_query_catalogue_refuses_bad_calls(store_path: Path, name: str, params: dict, message: str) -> None:
    with EventStore(store_path, read_only=True) as store, pytest.raises(ConfigError, match=message):
        QueryCatalog(store).run(name, params)


def test_injection_in_values_is_only_data(store_path: Path) -> None:
    with EventStore(store_path, read_only=True) as store:
        catalogue = QueryCatalog(store)
        assert catalogue.run("events_for_principal", {"principal": "alice' OR '1'='1"}) == []
        assert catalogue.run("record", {"record_id": "x'; DROP TABLE events; --"}) == []
        assert store.count() == 5


def test_baseline_store(tmp_path: Path) -> None:
    path = tmp_path / "ingest" / "baseline.duckdb"
    with BaselineStore(path) as baseline:
        assert not baseline.has_baseline("s3://b/")
        assert baseline.seen("s3://b/", "principal", {"alice"}) == set()
        baseline.record("s3://b/", "principal", {"alice", "bob"}, START)
        baseline.record("s3://b/", "principal", {"alice"}, START + timedelta(days=1))
        baseline.record("s3://b/", "region", set(), START)
        assert baseline.has_baseline("s3://b/")
        assert baseline.seen("s3://b/", "principal", {"alice", "carol"}) == {"alice"}
        assert baseline.seen("s3://other/", "principal", {"alice"}) == set()
        many = {f"user-{i}" for i in range(1200)}
        baseline.record("s3://b/", "principal_operation", many, START)
        assert len(baseline.seen("s3://b/", "principal_operation", many)) == 1200
        with pytest.raises(ConfigError, match="unknown baseline kind"):
            baseline.seen("s3://b/", "DROP", {"x"})
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    with BaselineStore(path) as again:
        assert again.has_baseline("s3://b/")
        # Long values are cut to 512 characters, so they still match next time.
        again.record("s3://b/", "principal", {"x" * 5000}, START)
        assert again.seen("s3://b/", "principal", {"x" * 512}) == {"x" * 512}


def test_retention_keeps_newest_and_touches_only_run_stores(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    runs.mkdir()
    for number in range(5):
        path = runs / StoreRetention.file_name(f"r{number}")
        path.write_bytes(b"x")
        path.with_name(path.name + ".wal").write_bytes(b"w")
        os.utime(path, (1_000_000 + number, 1_000_000 + number))
    (runs / "notes.duckdb").write_bytes(b"keep")
    (runs / "baseline.duckdb").write_bytes(b"keep")
    outside = tmp_path / "precious.duckdb"
    outside.write_bytes(b"keep")
    (runs / "run-link.duckdb").symlink_to(outside)
    removed = StoreRetention().prune(runs, keep=2)
    assert sorted(p.name for p in removed) == ["run-r0.duckdb", "run-r1.duckdb", "run-r2.duckdb"]
    left = sorted(p.name for p in runs.iterdir())
    assert left == [
        "baseline.duckdb",
        "notes.duckdb",
        "run-link.duckdb",
        "run-r3.duckdb",
        "run-r3.duckdb.wal",
        "run-r4.duckdb",
        "run-r4.duckdb.wal",
    ]
    assert outside.read_bytes() == b"keep"
    assert StoreRetention().prune(tmp_path / "missing") == []
    # keep=0 still keeps the newest store (the one just written).
    assert [p.name for p in StoreRetention().prune(runs, keep=0)] == ["run-r3.duckdb"]


@pytest.mark.parametrize(
    ("run_id", "name"),
    [("abc", "run-abc.duckdb"), ("../../etc/passwd", "run-______etc_passwd.duckdb"), ("", "run-run.duckdb")],
)
def test_retention_file_names_are_safe(run_id: str, name: str) -> None:
    assert StoreRetention.file_name(run_id) == name
    assert StoreRetention.PATTERN.match(StoreRetention.file_name("x" * 500))
