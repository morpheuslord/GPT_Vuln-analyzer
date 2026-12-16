from pathlib import Path

import pytest

from gva.errors import ConfigError
from gva.workflow.state import StateStore


def test_roundtrip_and_missing(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "sub" / "state.db")
    assert store.get_cursor("s3://b/p") is None
    store.stage_cursor("s3://b/p", "key-1")
    assert store.get_cursor("s3://b/p") is None  # staged only
    store.commit_cursors()
    assert StateStore(tmp_path / "sub" / "state.db").get_cursor("s3://b/p") == "key-1"


def test_discard_drops_staged(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    store.stage_cursor("a", "1")
    store.discard_cursors()
    store.commit_cursors()
    assert store.get_cursor("a") is None


def test_commit_overwrites_and_keeps_sources_independent(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    store.stage_cursor("a", "1")
    store.stage_cursor("b", "2")
    store.commit_cursors()
    store.stage_cursor("a", "3")
    store.commit_cursors()
    assert (store.get_cursor("a"), store.get_cursor("b")) == ("3", "2")


@pytest.mark.parametrize("source,value", [("", "x"), ("a" * 5000, "x"), ("a", ""), ("a", "x" * 5000), ("a", 5)])
def test_hostile_cursor_values_rejected(tmp_path: Path, source: str, value: object) -> None:
    with pytest.raises(ConfigError):
        StateStore(tmp_path / "s.db").stage_cursor(source, value)  # type: ignore[arg-type]


def test_unicode_source(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    store.stage_cursor("s3://bücher/日本", "ключ")
    store.commit_cursors()
    assert store.get_cursor("s3://bücher/日本") == "ключ"


def test_corrupt_database_is_config_error(tmp_path: Path) -> None:
    bad = tmp_path / "s.db"
    bad.write_bytes(b"this is not sqlite" * 100)
    with pytest.raises(ConfigError):
        StateStore(bad)


def test_unwritable_location_is_config_error(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")
    with pytest.raises(ConfigError):
        StateStore(blocker / "state.db")


def test_two_writers_do_not_corrupt(tmp_path: Path) -> None:
    one, two = StateStore(tmp_path / "s.db"), StateStore(tmp_path / "s.db")
    one.stage_cursor("a", "1")
    two.stage_cursor("b", "2")
    one.commit_cursors()
    two.commit_cursors()
    assert one.get_cursor("b") == "2" and two.get_cursor("a") == "1"
