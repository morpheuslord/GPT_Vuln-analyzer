"""Where mapped log records live during and after a run: a DuckDB file per run.

Records go in once, through ``EventStore.add``. Every detector and every query the LLM may
call then runs on a separate read-only connection (``EventStore.read_only``), and the LLM can
only reach the fixed, parameterised queries in ``QueryCatalog``: there is no free-form SQL.
``BaselineStore`` remembers which principals, regions and operations each source has shown
before, so "first seen" detections survive between runs.
"""

from __future__ import annotations

import contextlib
import hashlib
import re
import threading
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any, ClassVar

from pydantic import BaseModel, Field, JsonValue, field_validator

from gva.errors import ConfigError

__all__ = [
    "BaselineStore",
    "EventStore",
    "PrincipalRollup",
    "QueryCatalog",
    "StoreRetention",
    "StoredRecord",
]

ERROR_CODES = (
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "Client.UnauthorizedOperation",
    "AuthorizationFailed",
    "Forbidden",
    "PERMISSION_DENIED",
    "7",
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    record_id VARCHAR PRIMARY KEY,
    object_uri VARCHAR,
    format VARCHAR,
    class_uid INTEGER,
    time TIMESTAMP,
    principal VARCHAR,
    operation VARCHAR,
    service VARCHAR,
    src_ip VARCHAR,
    region VARCHAR,
    error_code VARCHAR,
    raw JSON,
    ocsf JSON,
    line VARCHAR
)
"""


def _duckdb() -> Any:
    import duckdb

    return duckdb


def utc_naive(moment: datetime | None) -> datetime | None:
    """Times are stored as plain UTC ``TIMESTAMP`` values (no time zone extension needed)."""
    if moment is None:
        return None
    if moment.tzinfo is not None:
        moment = moment.astimezone(UTC).replace(tzinfo=None)
    return moment


def as_utc(moment: datetime | None) -> datetime | None:
    if moment is None:
        return None
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)


def _private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.chmod(0o700)


def _private_files(path: Path) -> None:
    for candidate in (path, path.with_name(path.name + ".wal")):
        if candidate.exists() and not candidate.is_symlink():
            candidate.chmod(0o600)


class StoredRecord(BaseModel):
    """One row of ``events``. ``raw`` is the masked parsed record as JSON; ``line`` the masked source text."""

    record_id: str
    object_uri: str
    format: str
    class_uid: int | None = None
    time: datetime | None = None
    principal: str | None = None
    operation: str | None = None
    service: str | None = None
    src_ip: str | None = None
    region: str | None = None
    error_code: str | None = None
    raw: str = "{}"
    ocsf: str | None = None
    line: str = ""

    @staticmethod
    def make_id(object_uri: str, index: int) -> str:
        """A stable record id: the same object and position always give the same id."""
        return "R" + hashlib.sha256(f"{object_uri}\x1f{index}".encode()).hexdigest()[:15]

    def row(self) -> tuple[Any, ...]:
        return (
            self.record_id,
            self.object_uri,
            self.format,
            self.class_uid,
            utc_naive(self.time),
            self.principal,
            self.operation,
            self.service,
            self.src_ip,
            self.region,
            self.error_code,
            self.raw,
            self.ocsf,
            self.line,
        )


class PrincipalRollup(BaseModel):
    """What one principal did in this run, in numbers."""

    principal: str
    events: int
    errors: int
    operations: int
    regions: list[str] = Field(default_factory=list, max_length=20)
    src_ips: list[str] = Field(default_factory=list, max_length=20)
    first: datetime | None = None
    last: datetime | None = None

    @field_validator("regions", "src_ips", mode="before")
    @classmethod
    def _no_null_lists(cls, value: Any) -> Any:
        return [] if value is None else list(value)[:20]

    @field_validator("first", "last")
    @classmethod
    def _utc(cls, value: datetime | None) -> datetime | None:
        return as_utc(value)


class EventStore:
    """A DuckDB file holding one run's records (0600 inside a 0700 directory)."""

    BATCH = 1000

    def __init__(self, path: Path, read_only: bool = False) -> None:
        self.path = path
        self.read_only_mode = read_only
        if read_only:
            if not path.is_file():
                raise ConfigError(f"event store {path.name} does not exist")
            self._conn = _duckdb().connect(str(path), read_only=True)
        else:
            _private_dir(path.parent)
            self._conn = _duckdb().connect(str(path))
            _private_files(path)
            self._conn.execute(_SCHEMA)

    def __enter__(self) -> EventStore:
        return self

    def __exit__(self, kind: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None) -> None:
        self.close()

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None
            _private_files(self.path)

    def add(self, records: Iterable[StoredRecord]) -> int:
        """Insert records in batches; an id already stored is ignored. Returns the rows offered."""
        if self.read_only_mode:
            raise ConfigError("this event store connection is read-only")
        batch: list[tuple[Any, ...]] = []
        offered = 0
        for record in records:
            batch.append(record.row())
            offered += 1
            if len(batch) >= self.BATCH:
                self._insert(batch)
                batch = []
        if batch:
            self._insert(batch)
        return offered

    def _insert(self, batch: list[tuple[Any, ...]]) -> None:
        self._conn.executemany("INSERT OR IGNORE INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", batch)

    def read_only(self) -> EventStore:
        """Close this (writing) connection and reopen the file read-only."""
        self.close()
        return EventStore(self.path, read_only=True)

    def register_function(
        self, name: str, function: Callable[..., Any], params: list[str], returns: str, special_nulls: bool = False
    ) -> None:
        """Make a Python function callable from SQL on this connection (type names such as ``"VARCHAR"``)."""
        if self._conn is None:
            raise ConfigError("the event store is closed")
        duckdb = _duckdb()
        types = getattr(duckdb, "sqltypes", None) or duckdb.typing
        with contextlib.suppress(duckdb.Error):  # not registered yet
            self._conn.remove_function(name)
        self._conn.create_function(
            name,
            function,
            [getattr(types, kind) for kind in params],
            getattr(types, returns),
            null_handling="special" if special_nulls else "default",
        )

    def explain(self, sql: str) -> None:
        """Ask DuckDB to plan ``sql`` without running it; raises DuckDB's error when it does not bind."""
        self.query(f"EXPLAIN {sql}")

    def count(self) -> int:
        return int(self.query("SELECT count(*) AS n FROM events")[0]["n"])

    def query(self, sql: str, params: list[Any] | None = None, timeout_s: float | None = None) -> list[dict[str, Any]]:
        """Run GVA's own SQL with ``?`` parameters and return rows as dicts.

        With ``timeout_s`` the running query is interrupted after that long (DuckDB then raises).
        """
        if self._conn is None:
            raise ConfigError("the event store is closed")
        timer = threading.Timer(timeout_s, self._conn.interrupt) if timeout_s else None
        if timer is not None:
            timer.start()
        try:
            cursor = self._conn.execute(sql, params or [])
            names = [column[0] for column in cursor.description or []]
            return [dict(zip(names, row, strict=True)) for row in cursor.fetchall()]
        finally:
            if timer is not None:
                timer.cancel()

    def rollups(self, principals: list[str] | None = None, limit: int = 25) -> list[PrincipalRollup]:
        """Per-principal counts, for the named principals or the busiest ``limit`` ones."""
        limit = max(1, min(limit, 500))
        if principals is not None and not principals:
            return []
        sql = """
            SELECT principal,
                   count(*) AS events,
                   count(*) FILTER (WHERE list_contains(?::VARCHAR[], error_code)) AS errors,
                   count(DISTINCT operation) AS operations,
                   list_sort(list_distinct(list(region) FILTER (WHERE region IS NOT NULL)))[1:20] AS regions,
                   list_sort(list_distinct(list(src_ip) FILTER (WHERE src_ip IS NOT NULL)))[1:20] AS src_ips,
                   min(time) AS first,
                   max(time) AS last
            FROM events WHERE principal IS NOT NULL AND (? OR list_contains(?::VARCHAR[], principal))
            GROUP BY principal ORDER BY events DESC, principal LIMIT ?
        """
        params: list[Any] = [list(ERROR_CODES), principals is None, principals or [], limit]
        return [PrincipalRollup.model_validate(row) for row in self.query(sql, params)]


class QueryCatalog:
    """The only queries an LLM may run against the store: fixed SQL, typed parameters, capped rows."""

    MAX_LIMIT = 50
    MAX_TEXT = 512
    QUERIES: ClassVar[dict[str, tuple[str, tuple[str, ...], str]]] = {
        "record": ("record_id", (), "One stored record by its id."),
        "events_for_principal": ("principal", ("limit",), "Recent events of one principal."),
        "errors_for_principal": ("principal", ("limit",), "Failed calls (access denied and similar) of one principal."),
        "events_for_operation": ("operation", ("limit",), "Recent events with one operation name."),
        "events_from_ip": ("src_ip", ("limit",), "Recent events from one source IP address."),
        "principal_summary": ("principal", (), "Counts, regions and source IPs for one principal."),
        "operations_for_principal": ("principal", (), "Operations one principal called, with counts."),
    }

    def __init__(self, store: EventStore) -> None:
        self.store = store

    def names(self) -> list[str]:
        return list(self.QUERIES)

    def describe(self, name: str) -> str:
        return self.QUERIES[name][2]

    def run(self, name: str, params: dict[str, JsonValue]) -> list[dict[str, JsonValue]]:
        if name not in self.QUERIES:
            raise ConfigError(f"unknown query {name!r}; known: {', '.join(self.QUERIES)}")
        key, optional, _ = self.QUERIES[name]
        allowed = {key, *optional}
        unknown = set(params) - allowed
        if unknown:
            raise ConfigError(f"query {name!r} takes {', '.join(sorted(allowed))}, not {', '.join(sorted(unknown))}")
        value = params.get(key)
        if not isinstance(value, str) or not value or len(value) > self.MAX_TEXT:
            raise ConfigError(f"query {name!r} needs {key} as text of 1-{self.MAX_TEXT} characters")
        limit = params.get("limit", 20)
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= self.MAX_LIMIT:
            raise ConfigError(f"limit must be a whole number from 1 to {self.MAX_LIMIT}")
        rows = self._run(name, value, limit)
        return [{k: _json(v) for k, v in row.items()} for row in rows]

    def _run(self, name: str, value: str, limit: int) -> list[dict[str, Any]]:
        codes = list(ERROR_CODES)
        if name == "record":
            return self.store.query(
                "SELECT record_id, time, format, class_uid, principal, operation, service, src_ip, region, error_code "
                "FROM events WHERE record_id = ?",
                [value],
            )
        if name == "events_for_principal":
            return self.store.query(
                "SELECT record_id, time, format, class_uid, principal, operation, service, src_ip, region, error_code "
                "FROM events WHERE principal = ? ORDER BY time DESC NULLS LAST, record_id LIMIT ?",
                [value, limit],
            )
        if name == "errors_for_principal":
            return self.store.query(
                "SELECT record_id, time, format, class_uid, principal, operation, service, src_ip, region, error_code "
                "FROM events WHERE principal = ? AND list_contains(?::VARCHAR[], error_code) "
                "ORDER BY time DESC NULLS LAST, record_id LIMIT ?",
                [value, codes, limit],
            )
        if name == "events_for_operation":
            return self.store.query(
                "SELECT record_id, time, format, class_uid, principal, operation, service, src_ip, region, error_code "
                "FROM events WHERE operation = ? ORDER BY time DESC NULLS LAST, record_id LIMIT ?",
                [value, limit],
            )
        if name == "events_from_ip":
            return self.store.query(
                "SELECT record_id, time, format, class_uid, principal, operation, service, src_ip, region, error_code "
                "FROM events WHERE src_ip = ? ORDER BY time DESC NULLS LAST, record_id LIMIT ?",
                [value, limit],
            )
        if name == "principal_summary":
            return [rollup.model_dump(mode="json") for rollup in self.store.rollups([value])]
        return self.store.query(
            "SELECT operation, count(*) AS events, "
            "count(*) FILTER (WHERE list_contains(?::VARCHAR[], error_code)) AS errors "
            "FROM events WHERE principal = ? AND operation IS NOT NULL "
            "GROUP BY operation ORDER BY events DESC, operation LIMIT ?",
            [codes, value, self.MAX_LIMIT],
        )


def _json(value: Any) -> JsonValue:
    if isinstance(value, datetime):
        return as_utc(value).isoformat()  # type: ignore[union-attr]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, list):
        return [_json(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _json(v) for k, v in value.items()}
    return str(value)


class BaselineStore:
    """Values each source has shown before, kept between runs (principals, regions, operations)."""

    KINDS = frozenset({"principal", "region", "principal_operation"})
    MAX_VALUES = 10_000

    def __init__(self, path: Path) -> None:
        self.path = path
        _private_dir(path.parent)
        self._conn = _duckdb().connect(str(path))
        _private_files(path)
        self._conn.execute("CREATE TABLE IF NOT EXISTS sources (source_key VARCHAR PRIMARY KEY, created TIMESTAMP)")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS baseline (source_key VARCHAR, kind VARCHAR, value VARCHAR, "
            "first_seen TIMESTAMP, last_seen TIMESTAMP, PRIMARY KEY (source_key, kind, value))"
        )

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None
            _private_files(self.path)

    def __enter__(self) -> BaselineStore:
        return self

    def __exit__(self, kind: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None) -> None:
        self.close()

    def has_baseline(self, source_key: str) -> bool:
        row = self._conn.execute("SELECT 1 FROM sources WHERE source_key = ?", [source_key]).fetchone()
        return row is not None

    def seen(self, source_key: str, kind: str, values: set[str]) -> set[str]:
        """The subset of ``values`` this source has shown before."""
        self._kind(kind)
        if not values:
            return set()
        rows = self._conn.execute(
            "SELECT value FROM baseline WHERE source_key = ? AND kind = ? AND list_contains(?::VARCHAR[], value)",
            [source_key, kind, sorted(values)],
        ).fetchall()
        return {row[0] for row in rows}

    def record(self, source_key: str, kind: str, values: set[str], at: datetime) -> None:
        self._kind(kind)
        moment = utc_naive(at)
        self._conn.execute(
            "INSERT INTO sources VALUES (?, ?) ON CONFLICT (source_key) DO NOTHING", [source_key, moment]
        )
        rows = [(source_key, kind, value[:512], moment, moment) for value in sorted(values)[: self.MAX_VALUES]]
        if rows:
            self._conn.executemany(
                "INSERT INTO baseline VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT (source_key, kind, value) DO UPDATE SET last_seen = excluded.last_seen",
                rows,
            )

    def _kind(self, kind: str) -> None:
        if kind not in self.KINDS:
            raise ConfigError(f"unknown baseline kind {kind!r}")


class StoreRetention:
    """Deletes old run stores. Touches only files GVA names ``run-<id>.duckdb`` in its runs directory."""

    PATTERN = re.compile(r"^run-[A-Za-z0-9_-]{1,64}\.duckdb$")

    @staticmethod
    def file_name(run_id: str) -> str:
        safe = re.sub(r"[^A-Za-z0-9_-]", "_", run_id)[:64] or "run"
        return f"run-{safe}.duckdb"

    def prune(self, directory: Path, keep: int = 10) -> list[Path]:
        """Delete all but the ``keep`` newest run stores; return what was deleted."""
        if not directory.is_dir():
            return []
        stores = [
            path
            for path in directory.iterdir()
            if self.PATTERN.match(path.name) and not path.is_symlink() and path.is_file()
        ]
        stores.sort(key=lambda path: (path.stat().st_mtime, path.name), reverse=True)
        removed: list[Path] = []
        for path in stores[max(keep, 1) :]:
            for candidate in (path, path.with_name(path.name + ".wal")):
                if candidate.exists() and not candidate.is_symlink():
                    candidate.unlink()
            removed.append(path)
        return removed
