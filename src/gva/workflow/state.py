"""Ingest cursors: where the last run stopped reading each source.

Cursors are staged in memory while a run goes and only written by ``commit_cursors``, so a
crashed or interrupted run never skips data it did not finish. The file is the same SQLite
database as the findings history, in its own ``cursors`` table.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from gva.errors import ConfigError

MAX_CURSOR_CHARS = 4096
MAX_SOURCE_CHARS = 2048


class StateStore:
    """A small key-value store of ``source URI -> cursor``."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._staged: dict[str, str] = {}
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with self._session() as db:
                db.execute(
                    "CREATE TABLE IF NOT EXISTS cursors (source TEXT PRIMARY KEY, value TEXT NOT NULL, updated TEXT)"
                )
        except (sqlite3.DatabaseError, OSError) as exc:
            raise ConfigError(f"cannot open state database {path}: {exc}") from exc

    def get_cursor(self, source: str) -> str | None:
        """The last committed cursor for a source, or ``None`` if it was never read."""
        try:
            with self._session() as db:
                row = db.execute("SELECT value FROM cursors WHERE source = ?", (source,)).fetchone()
        except sqlite3.DatabaseError as exc:
            raise ConfigError(f"cannot read state database {self._path}: {exc}") from exc
        return None if row is None else str(row[0])

    def stage_cursor(self, source: str, value: str) -> None:
        """Remember a new cursor in memory until ``commit_cursors``."""
        if not source or len(source) > MAX_SOURCE_CHARS:
            raise ConfigError("ingest source URI is empty or too long for the state store")
        if not isinstance(value, str) or not value or len(value) > MAX_CURSOR_CHARS:
            raise ConfigError(
                f"ingest cursor for {source[:80]!r} must be a non-empty string under {MAX_CURSOR_CHARS} characters"
            )
        self._staged[source] = value

    def commit_cursors(self) -> None:
        """Write every staged cursor in one transaction."""
        if not self._staged:
            return
        now = datetime.now(UTC).isoformat()
        try:
            with self._session() as db:
                db.executemany(
                    "INSERT INTO cursors(source, value, updated) VALUES (?, ?, ?) "
                    "ON CONFLICT(source) DO UPDATE SET value = excluded.value, updated = excluded.updated",
                    [(source, value, now) for source, value in self._staged.items()],
                )
        except sqlite3.DatabaseError as exc:
            raise ConfigError(f"cannot write state database {self._path}: {exc}") from exc
        self._staged.clear()

    def discard_cursors(self) -> None:
        """Forget staged cursors (the run did not finish cleanly)."""
        self._staged.clear()

    @contextmanager
    def _session(self) -> Iterator[sqlite3.Connection]:
        """A short-lived connection: committed on success, rolled back on error, always closed."""
        db = sqlite3.connect(self._path, timeout=10)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            with db:
                yield db
        finally:
            db.close()
