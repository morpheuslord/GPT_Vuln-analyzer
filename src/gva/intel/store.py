"""The writable side of the offline intel database.

``LocalIntel`` (Foundation) answers questions; ``IntelStore`` is what the feed loaders write
through. It owns the base tables named in the foundation schema plus the extension tables
that scoring needs (CPE ranges, OSV fixes, CTID mappings, ExploitDB). Each feed replaces its
own tables inside one transaction, so a failed download never leaves half a snapshot.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ValidationError

from gva.errors import IntelUnavailable

SCHEMA = """
CREATE TABLE IF NOT EXISTS cve(id TEXT PRIMARY KEY, published TEXT, cvss_vector TEXT, description TEXT);
CREATE TABLE IF NOT EXISTS kev(id TEXT PRIMARY KEY, added TEXT);
CREATE TABLE IF NOT EXISTS epss(id TEXT PRIMARY KEY, score REAL, percentile REAL, date TEXT);
CREATE TABLE IF NOT EXISTS cwe(id TEXT PRIMARY KEY, name TEXT);
CREATE TABLE IF NOT EXISTS attack(id TEXT PRIMARY KEY, name TEXT);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS cve_cwe(cve_id TEXT, cwe_id TEXT);
CREATE TABLE IF NOT EXISTS cve_cpe(cve_id TEXT, criteria TEXT, vulnerable INTEGER,
    start_incl TEXT, start_excl TEXT, end_incl TEXT, end_excl TEXT);
CREATE TABLE IF NOT EXISTS cve_meta(id TEXT PRIMARY KEY, cvss_version TEXT, cvss_score REAL,
    severity TEXT, last_modified TEXT);
CREATE TABLE IF NOT EXISTS osv(id TEXT PRIMARY KEY, aliases_json TEXT, summary TEXT, modified TEXT);
CREATE TABLE IF NOT EXISTS osv_affected(osv_id TEXT, ecosystem TEXT, package TEXT,
    introduced TEXT, fixed TEXT, last_affected TEXT);
CREATE TABLE IF NOT EXISTS capec(id TEXT PRIMARY KEY, name TEXT, cwe_json TEXT);
CREATE TABLE IF NOT EXISTS attack_cve(cve_id TEXT, technique_id TEXT, mapping_type TEXT);
CREATE TABLE IF NOT EXISTS exploitdb(edb_id TEXT, cve_id TEXT, title TEXT, published TEXT, type TEXT, platform TEXT);
CREATE INDEX IF NOT EXISTS idx_cve_cpe_criteria ON cve_cpe(criteria);
CREATE INDEX IF NOT EXISTS idx_cve_cpe_cve ON cve_cpe(cve_id);
CREATE INDEX IF NOT EXISTS idx_cve_cwe ON cve_cwe(cve_id);
CREATE INDEX IF NOT EXISTS idx_osv_affected_pkg ON osv_affected(package);
CREATE INDEX IF NOT EXISTS idx_exploitdb_cve ON exploitdb(cve_id);
CREATE INDEX IF NOT EXISTS idx_attack_cve ON attack_cve(cve_id);
"""

# Tables every reader relies on; a file without them is not a GVA intel database.
# Complete literal statements, so no SQL is ever built from a table name.
CLEAR_STATEMENTS: dict[str, str] = {
    "cve": "DELETE FROM cve",
    "kev": "DELETE FROM kev",
    "epss": "DELETE FROM epss",
    "cwe": "DELETE FROM cwe",
    "attack": "DELETE FROM attack",
    "cve_cwe": "DELETE FROM cve_cwe",
    "cve_cpe": "DELETE FROM cve_cpe",
    "cve_meta": "DELETE FROM cve_meta",
    "osv": "DELETE FROM osv",
    "osv_affected": "DELETE FROM osv_affected",
    "capec": "DELETE FROM capec",
    "attack_cve": "DELETE FROM attack_cve",
    "exploitdb": "DELETE FROM exploitdb",
}
DELETE_BY_CVE_STATEMENTS: dict[str, str] = {
    "cve": "DELETE FROM cve WHERE id=?",
    "cve_meta": "DELETE FROM cve_meta WHERE id=?",
    "cve_cwe": "DELETE FROM cve_cwe WHERE cve_id=?",
    "cve_cpe": "DELETE FROM cve_cpe WHERE cve_id=?",
}

REQUIRED_TABLES = frozenset(
    {
        "cve",
        "kev",
        "epss",
        "cwe",
        "attack",
        "meta",
        "cve_cwe",
        "cve_cpe",
        "cve_meta",
        "osv",
        "osv_affected",
        "attack_cve",
        "exploitdb",
    }
)

SNAPSHOT_PREFIX = "snapshot."
# ``LocalIntel.snapshot_age_days`` reads ``<source>_fetched`` rows holding a Unix time.
FETCHED_SUFFIX = "_fetched"


class Snapshot(BaseModel):
    """What one feed download left in the database."""

    source: str
    fetched_at: datetime
    sha256: str
    records: int
    url: str
    skipped: int = 0
    etag: str | None = None


class IntelStore:
    """SQLite intel database with transactional per-source writes.

    ``open`` is for the updater (the only writer). Analysis code uses ``open_readonly``, which
    never creates, migrates or changes the file.
    """

    def __init__(self, conn: sqlite3.Connection, path: Path, readonly: bool = False) -> None:
        self.conn = conn
        self.path = path
        self.readonly = readonly

    @classmethod
    def open(cls, path: Path) -> IntelStore:
        """Open (and create if needed) the database. A corrupt file raises ``IntelUnavailable``."""
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            # isolation_level=None: transactions are explicit, see ``transaction``.
            conn = sqlite3.connect(path, isolation_level=None, timeout=30)
            conn.execute("PRAGMA busy_timeout=30000")
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA)
        except (sqlite3.DatabaseError, OSError) as exc:
            raise IntelUnavailable(f"Intel database {path} is unusable: {exc}") from exc
        return cls(conn, path)

    @classmethod
    def open_readonly(cls, path: Path) -> IntelStore:
        """Open an existing database for reading only.

        A missing, corrupt or foreign file raises ``IntelUnavailable``; nothing is ever created.
        The connection may be used from another thread (one at a time), because tools are
        sometimes driven from a worker thread.
        """
        if not path.is_file():
            raise IntelUnavailable(f"No intel database at {path}; run 'gva intel update'.")
        try:
            conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, check_same_thread=False)
            conn.execute("PRAGMA query_only=ON")
            tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        except sqlite3.DatabaseError as exc:
            raise IntelUnavailable(f"Intel database {path} is unusable: {exc}") from exc
        missing = sorted(REQUIRED_TABLES - tables)
        if missing:
            conn.close()
            raise IntelUnavailable(f"Intel database {path} is incomplete (missing {', '.join(missing)}).")
        return cls(conn, path, readonly=True)

    def close(self) -> None:
        self.conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Commit when the block ends, roll everything back if it raises."""
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield self.conn
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        self.conn.execute("COMMIT")

    def clear(self, table: str) -> None:
        """Empty one table. Only the tables the feeds own are accepted."""
        statement = CLEAR_STATEMENTS.get(table)
        if statement is None:
            raise ValueError(f"unknown intel table: {table}")
        self.conn.execute(statement)

    def delete_cves(self, table: str, cve_ids: Sequence[str]) -> None:
        """Drop every row of ``table`` that belongs to the given CVE ids."""
        statement = DELETE_BY_CVE_STATEMENTS.get(table)
        if statement is None:
            raise ValueError(f"table is not keyed by CVE id: {table}")
        self.conn.executemany(statement, [(c,) for c in cve_ids])

    def write(self, table: str, columns: Sequence[str], rows: Iterable[Sequence[Any]], replace_all: bool) -> int:
        """Insert rows into a table, optionally clearing it first. Call inside ``transaction``.

        Table and column names come from loader class constants, never from feed data.
        """
        if replace_all:
            self.clear(table)
        marks = ",".join("?" for _ in columns)
        sql = f"INSERT OR REPLACE INTO {table}({','.join(columns)}) VALUES({marks})"
        cur = self.conn.executemany(sql, rows)
        return max(cur.rowcount, 0)

    def record_snapshot(self, source: str, snap: Snapshot) -> None:
        """Store the snapshot record, plus the ``<source>_fetched`` stamp ``LocalIntel`` reads for its age."""
        self.conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)", (SNAPSHOT_PREFIX + source, snap.model_dump_json())
        )
        self.conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)",
            (source + FETCHED_SUFFIX, repr(snap.fetched_at.timestamp())),
        )

    def snapshot(self, source: str) -> Snapshot | None:
        row = self.conn.execute("SELECT value FROM meta WHERE key=?", (SNAPSHOT_PREFIX + source,)).fetchone()
        if row is None:
            return None
        try:
            return Snapshot.model_validate_json(row[0])
        except ValidationError:
            return None

    def snapshots(self) -> dict[str, Snapshot]:
        found: dict[str, Snapshot] = {}
        for key, value in self.conn.execute("SELECT key, value FROM meta WHERE key LIKE ?", (SNAPSHOT_PREFIX + "%",)):
            try:
                found[key.removeprefix(SNAPSHOT_PREFIX)] = Snapshot.model_validate_json(value)
            except ValidationError:
                continue
        return dict(sorted(found.items(), key=lambda kv: kv[1].fetched_at))

    @staticmethod
    def now() -> datetime:
        return datetime.now(UTC)
