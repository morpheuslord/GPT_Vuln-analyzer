"""Tests for the intel lookup interface, NullIntel and LocalIntel."""

from __future__ import annotations

import sqlite3
import time
from contextlib import closing
from pathlib import Path

import pytest

from gva.errors import IntelUnavailable
from gva.intel.lookup import IntelLookup, LocalIntel, NullIntel


def test_null_intel_answers_nothing() -> None:
    intel = NullIntel()
    assert isinstance(intel, IntelLookup)
    assert intel.has_cve("CVE-2021-44228") is False
    assert intel.has_cwe("CWE-79") is False
    assert intel.has_attack("T1059") is False
    assert intel.kev("CVE-2021-44228") is None
    assert intel.epss("CVE-2021-44228") is None
    assert intel.snapshot_age_days() is None


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "intel.db"


def _insert(path: Path, sql: str, *params: object) -> None:
    with closing(sqlite3.connect(path)) as conn:
        conn.execute(sql, params)
        conn.commit()


def test_local_intel_creates_schema_and_queries(db_path: Path) -> None:
    intel = LocalIntel.open(db_path)
    assert isinstance(intel, IntelLookup)
    assert db_path.exists()
    assert intel.has_cve("CVE-2021-44228") is False
    assert intel.snapshot_age_days() is None

    _insert(db_path, "INSERT INTO cve VALUES (?,?,?,?)", "CVE-2021-44228", "2021-12-10", "v", "log4shell")
    _insert(db_path, "INSERT INTO kev VALUES (?,?)", "CVE-2021-44228", "2021-12-10")
    _insert(db_path, "INSERT INTO epss VALUES (?,?,?,?)", "CVE-2021-44228", 0.97, 0.999, "2026-12-01")
    _insert(db_path, "INSERT INTO cwe VALUES (?,?)", "CWE-79", "XSS")
    _insert(db_path, "INSERT INTO attack VALUES (?,?)", "T1059.001", "PowerShell")
    _insert(db_path, "INSERT INTO cve VALUES (?,?,?,?)", "CVE-2020-0001", None, None, None)
    _insert(db_path, "INSERT INTO meta VALUES (?,?)", "cve_fetched", str(time.time() - 2 * 86400))
    _insert(db_path, "INSERT INTO meta VALUES (?,?)", "kev_fetched", str(time.time() - 5 * 86400))

    assert intel.has_cve("CVE-2021-44228")
    assert intel.has_cve("cve-2021-44228")
    assert not intel.has_cve("CVE-1999-0001")
    assert intel.kev("CVE-2021-44228") is True
    assert intel.kev("CVE-2020-0001") is False
    assert intel.epss("CVE-2021-44228") == pytest.approx(0.97)
    assert intel.epss("CVE-2020-0001") is None
    assert intel.has_cwe("CWE-79")
    assert not intel.has_cwe("CWE-9999")
    assert intel.has_attack("T1059.001")
    assert not intel.has_attack("T9999")
    age = intel.snapshot_age_days()
    assert age is not None
    assert age == pytest.approx(5, abs=0.1)  # the oldest snapshot wins


def test_kev_is_none_without_kev_snapshot(db_path: Path) -> None:
    intel = LocalIntel.open(db_path)
    assert intel.kev("CVE-2021-44228") is None


def test_open_is_idempotent_and_keeps_data(db_path: Path) -> None:
    LocalIntel.open(db_path)
    _insert(db_path, "INSERT INTO cwe VALUES (?,?)", "CWE-1", "x")
    assert LocalIntel.open(db_path).has_cwe("CWE-1")


def test_open_creates_parent_directory(tmp_path: Path) -> None:
    intel = LocalIntel.open(tmp_path / "a" / "b" / "intel.db")
    assert intel.has_cve("CVE-2021-44228") is False


def test_hostile_ids_are_just_misses(db_path: Path) -> None:
    intel = LocalIntel.open(db_path)
    for bad in ("", "' OR 1=1 --", "CVE-2021-44228; DROP TABLE cve", "\x00", "A" * 100_000):
        assert intel.has_cve(bad) is False
        assert intel.has_cwe(bad) is False
        assert intel.has_attack(bad) is False
        assert intel.epss(bad) is None
    assert intel.has_cve("CVE-1") is False  # tables still intact


def test_unparseable_meta_timestamp_is_ignored(db_path: Path) -> None:
    intel = LocalIntel.open(db_path)
    _insert(db_path, "INSERT INTO meta VALUES (?,?)", "cve_fetched", "yesterday-ish")
    assert intel.snapshot_age_days() is None


def test_local_intel_corrupt_db_raises_intel_unavailable(db_path: Path) -> None:
    db_path.write_bytes(b"this is definitely not a sqlite database" * 50)
    with pytest.raises(IntelUnavailable):
        LocalIntel.open(db_path)


def test_database_corrupted_after_open_raises_intel_unavailable(db_path: Path) -> None:
    intel = LocalIntel.open(db_path)
    db_path.write_bytes(b"garbage" * 1000)
    with pytest.raises(IntelUnavailable):
        intel.has_cve("CVE-2021-44228")


def test_unopenable_path_raises_intel_unavailable(tmp_path: Path) -> None:
    with pytest.raises(IntelUnavailable):
        LocalIntel.open(tmp_path)  # a directory, not a file


def test_odd_timestamps_are_ignored_or_clamped(db_path: Path) -> None:
    intel = LocalIntel.open(db_path)
    _insert(db_path, "INSERT INTO meta VALUES (?,?)", "a_fetched", "nan")
    _insert(db_path, "INSERT INTO meta VALUES (?,?)", "b_fetched", "inf")
    _insert(db_path, "INSERT INTO meta VALUES (?,?)", "c_fetched", "-inf")
    assert intel.snapshot_age_days() is None
    _insert(db_path, "INSERT INTO meta VALUES (?,?)", "d_fetched", str(time.time() + 10 * 86400))
    assert intel.snapshot_age_days() == 0.0


def test_non_fetched_meta_keys_do_not_count(db_path: Path) -> None:
    intel = LocalIntel.open(db_path)
    _insert(db_path, "INSERT INTO meta VALUES (?,?)", "xfetched", str(time.time() - 86400))
    assert intel.snapshot_age_days() is None


def test_vanished_file_raises_and_is_not_recreated(db_path: Path) -> None:
    intel = LocalIntel.open(db_path)
    db_path.unlink()
    with pytest.raises(IntelUnavailable):
        intel.has_cve("CVE-2021-44228")
    assert not db_path.exists()
