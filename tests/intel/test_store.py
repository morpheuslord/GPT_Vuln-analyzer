"""IntelStore: schema, transactions and snapshot bookkeeping."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from gva.errors import IntelUnavailable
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
