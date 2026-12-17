"""Tests for the findings store and run diff."""

import os
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import pytest

from gva.core.evidence import Severity
from gva.core.findings import (
    Confidence,
    Finding,
    Ledger,
    Origin,
    ReconciliationState,
    VerificationStatus,
)
from gva.core.results import RunResult
from gva.errors import ConfigError
from gva.store import FindingsDB


def make_finding(key: str, summary: str = "", title: str | None = None) -> Finding:
    return Finding(
        fingerprint=Finding.make_fingerprint("headers", "example.com", key),
        tool="headers",
        subject="example.com",
        title=title or f"title {key}",
        severity=Severity.MEDIUM,
        state=ReconciliationState.DET_ONLY,
        origin=Origin.DETERMINISTIC,
        rule_id=key,
        fact_refs=[],
        evidence_refs=[],
        det_finding=None,
        llm_views=[],
        verification=VerificationStatus.NOT_CHECKED,
        confidence=Confidence(rule=0.9, llm_verbalized=None, provider_agreement=None, self_consistency=None),
        needs_review=False,
        summary=summary,
        cwe=None,
        cves=[],
    )


def make_result(
    run_id: str,
    keys: list[str],
    *,
    hypotheses: list[str] | None = None,
    name: str = "headers",
    summary: str = "",
    kind: Literal["tool", "workflow"] = "tool",
) -> RunResult:
    now = datetime.now(UTC)
    return RunResult(
        run_id=run_id,
        kind=kind,
        name=name,
        started=now,
        finished=now,
        ledger=Ledger(
            run_id=run_id,
            findings=[make_finding(k, summary) for k in keys],
            hypotheses=[make_finding(k, summary) for k in hypotheses or []],
            errors={},
        ),
        reports=[],
        errors={},
    )


@pytest.fixture
def db(tmp_path: Path) -> FindingsDB:
    return FindingsDB(tmp_path / "nested" / "dir" / "gva.db")


def fingerprints(findings: list[Finding]) -> set[str]:
    return {f.fingerprint for f in findings}


def test_db_records_and_diffs(db: FindingsDB) -> None:
    run1 = make_result("r1", ["A", "B"])
    db.record(run1)
    run2 = make_result("r2", ["B", "C"])
    d = db.diff(run2, db.last_run_id("headers"))
    fp = {k: Finding.make_fingerprint("headers", "example.com", k) for k in "ABC"}
    assert fingerprints(d.new) == {fp["C"]}
    assert fingerprints(d.unchanged) == {fp["B"]}
    assert fingerprints(d.resolved) == {fp["A"]}
    # Resolved findings come from the stored run, round-tripped intact.
    assert d.resolved[0] == run1.ledger.findings[0]


def test_diff_ignores_hypotheses(db: FindingsDB) -> None:
    db.record(make_result("r1", ["A"], hypotheses=["H"]))
    assert fingerprints(db.load("r1")) == {Finding.make_fingerprint("headers", "example.com", "A")}
    d = db.diff(make_result("r2", ["A"], hypotheses=["H2"]), "r1")
    assert d.new == [] and d.resolved == [] and len(d.unchanged) == 1


def test_diff_stable_across_llm_wording(db: FindingsDB) -> None:
    db.record(make_result("r1", ["A"], summary="the model says one thing"))
    d = db.diff(make_result("r2", ["A"], summary="completely different wording"), "r1")
    assert len(d.unchanged) == 1 and d.new == [] and d.resolved == []
    # The unchanged finding is the current run's version, not the stored one.
    assert d.unchanged[0].summary == "completely different wording"


def test_first_run_everything_new(db: FindingsDB) -> None:
    d = db.diff(make_result("r1", ["A", "B"]), None)
    assert len(d.new) == 2 and d.unchanged == [] and d.resolved == []


def test_diff_unknown_previous_run_treats_all_as_new(db: FindingsDB) -> None:
    d = db.diff(make_result("r2", ["A"]), "does-not-exist")
    assert len(d.new) == 1 and d.resolved == []


def test_empty_runs(db: FindingsDB) -> None:
    db.record(make_result("r1", []))
    d = db.diff(make_result("r2", []), "r1")
    assert (d.new, d.unchanged, d.resolved) == ([], [], [])
    assert db.load("r1") == []


def test_load_unknown_run_is_empty(db: FindingsDB) -> None:
    assert db.load("nope") == []


def test_last_run_id_by_name_and_before(db: FindingsDB) -> None:
    assert db.last_run_id("headers") is None
    db.record(make_result("r1", ["A"]))
    db.record(make_result("r2", ["A"]))
    db.record(make_result("x1", ["A"], name="other"))
    assert db.last_run_id("headers") == "r2"
    assert db.last_run_id("headers", before="r2") == "r1"
    assert db.last_run_id("headers", before="r1") is None
    assert db.last_run_id("other") == "x1"
    assert db.last_run_id("missing") is None
    assert db.last_run_id("headers", before="unknown-run") is None


def test_record_same_run_twice_is_idempotent(db: FindingsDB) -> None:
    db.record(make_result("r1", ["A", "B"]))
    db.record(make_result("r1", ["A"]))
    assert len(db.load("r1")) == 1


def test_duplicate_fingerprints_in_one_run_collapse(db: FindingsDB) -> None:
    db.record(make_result("r1", ["A", "A"]))
    assert len(db.load("r1")) == 1


def test_hostile_strings_stored_literally(db: FindingsDB, tmp_path: Path) -> None:
    nasty = "'; DROP TABLE findings; --"
    result = make_result("r1'; DROP TABLE runs; --", ["A"], summary=nasty)
    db.record(result)
    loaded = db.load(result.run_id)
    assert loaded[0].summary == nasty
    assert db.last_run_id("headers") == result.run_id


def test_survives_reopen(tmp_path: Path) -> None:
    path = tmp_path / "gva.db"
    FindingsDB(path).record(make_result("r1", ["A"]))
    assert len(FindingsDB(path).load("r1")) == 1


def test_db_on_readonly_path_raises_config_error(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root ignores directory permissions")
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0o500)
    try:
        with pytest.raises(ConfigError):
            FindingsDB(locked / "sub" / "gva.db")
    finally:
        locked.chmod(0o700)


def test_db_path_is_a_directory_raises_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        FindingsDB(tmp_path)


def test_db_path_is_not_a_database_raises_config_error(tmp_path: Path) -> None:
    bad = tmp_path / "bad.db"
    bad.write_bytes(b"this is definitely not sqlite" * 100)
    with pytest.raises(ConfigError):
        FindingsDB(bad)


def test_corrupt_finding_json_raises_config_error(tmp_path: Path) -> None:
    path = tmp_path / "gva.db"
    store = FindingsDB(path)
    store.record(make_result("r1", ["A"]))
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE findings SET json = '{not json'")
    with pytest.raises(ConfigError):
        store.load("r1")


def test_db_concurrent_writers(tmp_path: Path) -> None:
    path = tmp_path / "gva.db"
    store = FindingsDB(path)
    errors: list[BaseException] = []

    def write(run_id: str) -> None:
        try:
            for i in range(10):
                store.record(make_result(f"{run_id}-{i}", [f"k{n}" for n in range(30)]))
        except BaseException as exc:  # noqa: BLE001 - surfaced by the assert below
            errors.append(exc)

    threads = [threading.Thread(target=write, args=(rid,)) for rid in ("a", "b")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    other = FindingsDB(path)
    for rid in ("a", "b"):
        for i in range(10):
            assert len(other.load(f"{rid}-{i}")) == 30


def test_run_name_known_unknown_and_workflow(db: FindingsDB, tmp_path: Path) -> None:
    db.record(make_result("r1", ["A"]))
    db.record(make_result("w1", ["A"], name="nightly", kind="workflow"))
    assert db.run_name("r1") == "headers"
    assert db.run_name("w1") == "nightly"
    assert db.run_name("nope") is None
    assert db.run_name("") is None
    with sqlite3.connect(tmp_path / "nested" / "dir" / "gva.db") as conn:
        kinds = dict(conn.execute("SELECT run_id, kind FROM runs"))
    assert kinds == {"r1": "tool", "w1": "workflow"}
