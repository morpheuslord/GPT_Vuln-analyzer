"""Findings history in SQLite, and the diff that tells CI what is new since last time.

Only ``Ledger.findings`` are recorded; hypotheses never enter the history or the diff.
Fingerprints come from the deterministic subject and rule key only, so changes in LLM
wording never create churn.

Owned by Foundation Task 10a. ``Diff`` lives in ``gva.core.results``.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING

from pydantic import ValidationError

from gva.core.findings import Finding
from gva.core.results import Diff
from gva.errors import ConfigError

if TYPE_CHECKING:
    from gva.core.results import RunResult

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    started TEXT NOT NULL,
    finished TEXT NOT NULL,
    seq INTEGER
);
CREATE INDEX IF NOT EXISTS runs_by_name ON runs (name, seq);
CREATE TABLE IF NOT EXISTS findings (
    run_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    state TEXT NOT NULL,
    severity INTEGER NOT NULL,
    json TEXT NOT NULL,
    PRIMARY KEY (run_id, fingerprint)
);
"""


class FindingsDB:
    """One SQLite file of runs and their findings.

    Tables: ``runs(run_id PRIMARY KEY, name, kind, started, finished)`` and
    ``findings(run_id, fingerprint, state, severity, json, PRIMARY KEY(run_id, fingerprint))``.
    Safe for two writers at once. A path that cannot be written raises ``ConfigError``.
    """

    def __init__(self, path: Path) -> None:
        """Open (or create) the database, creating parent directories and the schema."""
        self._path = Path(path)
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._connect() as conn:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.executescript(_SCHEMA)
        except (OSError, sqlite3.Error) as exc:
            raise ConfigError(f"cannot use findings database at {self._path}: {exc}") from exc

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """A short-lived connection per call, so threads never share one. Commits on success."""
        conn = sqlite3.connect(self._path, timeout=30)
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def record(self, result: RunResult) -> None:
        """Store a run and its ``Ledger.findings`` (never hypotheses)."""
        rows = {
            f.fingerprint: (
                result.run_id,
                f.fingerprint,
                f.state.value,
                int(f.severity),
                f.model_dump_json(),
            )
            for f in result.ledger.findings
        }
        try:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM findings WHERE run_id = ?", (result.run_id,))
                # seq keeps run order exact even when two runs share a timestamp.
                conn.execute(
                    "INSERT OR REPLACE INTO runs VALUES (?, ?, ?, ?, ?, "
                    "(SELECT COALESCE(MAX(seq), 0) + 1 FROM runs))",
                    (
                        result.run_id,
                        result.name,
                        result.kind,
                        result.started.isoformat(),
                        result.finished.isoformat(),
                    ),
                )
                conn.executemany("INSERT INTO findings VALUES (?, ?, ?, ?, ?)", rows.values())
        except sqlite3.Error as exc:
            raise ConfigError(f"cannot write to findings database {self._path}: {exc}") from exc

    def last_run_id(self, name: str, before: str | None = None) -> str | None:
        """The most recent run with this tool or workflow name, optionally before a given run."""
        query = "SELECT run_id FROM runs WHERE name = ?"
        args: list[str] = [name]
        if before is not None:
            query += " AND seq < (SELECT seq FROM runs WHERE run_id = ?)"
            args.append(before)
        query += " ORDER BY seq DESC LIMIT 1"
        try:
            with self._connect() as conn:
                row = conn.execute(query, args).fetchone()
        except sqlite3.Error as exc:
            raise ConfigError(f"cannot read findings database {self._path}: {exc}") from exc
        return None if row is None else str(row[0])

    def run_name(self, run_id: str) -> str | None:
        """The tool or workflow name a run was recorded under, or None for an unknown run."""
        try:
            with self._connect() as conn:
                row = conn.execute("SELECT name FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        except sqlite3.Error as exc:
            raise ConfigError(f"cannot read findings database {self._path}: {exc}") from exc
        return None if row is None else str(row[0])

    def load(self, run_id: str) -> list[Finding]:
        """Every finding recorded for a run. An unknown run gives an empty list."""
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT json FROM findings WHERE run_id = ? ORDER BY rowid", (run_id,)
                ).fetchall()
            return [Finding.model_validate_json(row[0]) for row in rows]
        except sqlite3.Error as exc:
            raise ConfigError(f"cannot read findings database {self._path}: {exc}") from exc
        except ValidationError as exc:
            raise ConfigError(f"findings database {self._path} holds damaged data: {exc}") from exc

    def diff(self, result: RunResult, previous_run_id: str | None) -> Diff:
        """Compare a run with an earlier one by fingerprint: new, unchanged and resolved.

        With no previous run, everything is new.
        """
        current = {f.fingerprint: f for f in result.ledger.findings}
        previous = {f.fingerprint: f for f in self.load(previous_run_id)} if previous_run_id else {}
        return Diff(
            new=[f for fp, f in current.items() if fp not in previous],
            unchanged=[f for fp, f in current.items() if fp in previous],
            resolved=[f for fp, f in previous.items() if fp not in current],
        )
