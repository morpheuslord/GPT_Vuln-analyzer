"""IntelStore: schema, transactions and snapshot bookkeeping."""

import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest

from gva.errors import IntelUnavailable
from gva.intel.lookup import LocalIntel
from gva.intel.store import IntelStore, Snapshot


def snap(source: str, when: datetime | None = None) -> Snapshot:
    return Snapshot(source=source, fetched_at=when or datetime.now(UTC), sha256="ab", records=1, url="https://x")


def test_store_creates_extension_tables_and_reopens(tmp_path: Path) -> None:
    path = tmp_path / "intel.db"
    store = IntelStore.open(path)
    names = {r[0] for r in store.conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"cve", "kev", "epss", "cwe", "attack", "meta", "cve_cpe", "osv_affected", "exploitdb"} <= names
    store.close()
    IntelStore.open(path).close()


def test_transaction_rolls_back_on_error(tmp_path: Path) -> None:
    store = IntelStore.open(tmp_path / "i.db")
    with pytest.raises(RuntimeError), store.transaction():
        store.write("kev", ("id", "added"), [("CVE-2021-44228", "2021-12-10")], replace_all=False)
        raise RuntimeError("boom")
    assert store.conn.execute("SELECT COUNT(*) FROM kev").fetchone()[0] == 0


def test_write_replace_all_clears_old_rows(tmp_path: Path) -> None:
    store = IntelStore.open(tmp_path / "i.db")
    with store.transaction():
        store.write("kev", ("id", "added"), [("CVE-2020-0001", "x")], replace_all=True)
    with store.transaction():
        store.write("kev", ("id", "added"), [("CVE-2020-0002", "y")], replace_all=True)
    assert [r[0] for r in store.conn.execute("SELECT id FROM kev")] == ["CVE-2020-0002"]


def test_snapshot_roundtrip_and_status_order(tmp_path: Path) -> None:
    store = IntelStore.open(tmp_path / "i.db")
    assert store.snapshot("kev") is None
    with store.transaction():
        store.record_snapshot("kev", snap("kev", datetime(2026, 1, 2, tzinfo=UTC)))
        store.record_snapshot("epss", snap("epss", datetime(2026, 1, 1, tzinfo=UTC)))
    assert store.snapshot("kev") is not None
    assert list(store.snapshots()) == ["epss", "kev"]


def test_garbage_snapshot_value_is_ignored(tmp_path: Path) -> None:
    store = IntelStore.open(tmp_path / "i.db")
    store.conn.execute("INSERT INTO meta VALUES('snapshot.kev', 'not json')")
    assert store.snapshot("kev") is None
    assert store.snapshots() == {}


def test_corrupt_sqlite_file_raises_intel_unavailable(tmp_path: Path) -> None:
    path = tmp_path / "i.db"
    path.write_bytes(b"this is definitely not sqlite" * 50)
    with pytest.raises(IntelUnavailable):
        IntelStore.open(path)


def test_unwritable_location_raises_intel_unavailable(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")
    with pytest.raises(IntelUnavailable):
        IntelStore.open(blocker / "sub" / "i.db")


def test_record_snapshot_writes_the_stamp_local_intel_reads(tmp_path: Path) -> None:
    path = tmp_path / "intel.db"
    store = IntelStore.open(path)
    when = datetime(2026, 1, 1, tzinfo=UTC)
    with store.transaction():
        store.record_snapshot("kev", snap("kev", when))
    stamp = store.conn.execute("SELECT value FROM meta WHERE key = 'kev_fetched'").fetchone()[0]
    assert float(stamp) == when.timestamp()
    store.close()
    age = LocalIntel(path).snapshot_age_days()
    assert age is not None and age > 300


def test_open_readonly_reads_but_never_writes(tmp_path: Path) -> None:
    path = tmp_path / "intel.db"
    writer = IntelStore.open(path)
    with writer.transaction():
        writer.write("kev", ("id", "added"), [("CVE-2021-44228", "2021-12-10")], replace_all=False)
    writer.close()
    reader = IntelStore.open_readonly(path)
    assert reader.readonly
    assert reader.conn.execute("SELECT id FROM kev").fetchall() == [("CVE-2021-44228",)]
    with pytest.raises(sqlite3.Error):
        reader.conn.execute("DELETE FROM kev")
    reader.close()


def test_open_readonly_never_creates_and_refuses_foreign_files(tmp_path: Path) -> None:
    missing = tmp_path / "absent" / "intel.db"
    with pytest.raises(IntelUnavailable):
        IntelStore.open_readonly(missing)
    assert not missing.parent.exists()

    garbage = tmp_path / "garbage.db"
    garbage.write_bytes(b"this is definitely not sqlite" * 50)
    with pytest.raises(IntelUnavailable):
        IntelStore.open_readonly(garbage)

    foreign = tmp_path / "foreign.db"
    conn = sqlite3.connect(foreign)
    conn.execute("CREATE TABLE cve(id TEXT)")
    conn.commit()
    conn.close()
    with pytest.raises(IntelUnavailable, match="incomplete"):
        IntelStore.open_readonly(foreign)
    with pytest.raises(IntelUnavailable):
        IntelStore.open_readonly(tmp_path)  # a directory is not a database
