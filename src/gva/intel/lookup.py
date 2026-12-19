"""How the rest of GVA asks the offline intel store about identifiers.

Validators use it to accept a CVE, CWE or ATT&CK ID only when it really exists; scoring uses
KEV and EPSS. All lookups are local; nothing here touches the network.

Owned by Foundation Task 7 (interface, ``NullIntel``, ``LocalIntel`` schema). The loaders
that fill the database arrive in workstream ``w7-intel``.
"""

from __future__ import annotations

import math
import sqlite3
import time
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import Any, Final, Protocol, TypeVar, runtime_checkable

from gva.errors import IntelUnavailable

T = TypeVar("T")

# What KEV and EPSS lookups answer when there is no data to answer from.
UNKNOWN: Final = None


@runtime_checkable
class IntelLookup(Protocol):
    """Read-only questions about known identifiers."""

    def has_cve(self, cve_id: str) -> bool:
        """True when the CVE exists in the snapshot."""
        ...

    def has_cwe(self, cwe_id: str) -> bool:
        """True when the CWE exists in the snapshot."""
        ...

    def has_attack(self, technique_id: str) -> bool:
        """True when the ATT&CK technique (``T1234`` or ``T1234.001``) exists."""
        ...

    def kev(self, cve_id: str) -> bool | None:
        """True if on CISA KEV, False if not, None when there is no KEV snapshot."""
        ...

    def epss(self, cve_id: str) -> float | None:
        """EPSS probability (0-1), or None when unknown."""
        ...

    def snapshot_age_days(self) -> float | None:
        """Age of the oldest snapshot in days, or None when nothing has been downloaded."""
        ...


class NullIntel:
    """Intel used when no snapshot exists: knows nothing, so every lookup is False or None."""

    def has_cve(self, cve_id: str) -> bool:
        del cve_id  # required by the IntelLookup protocol's signature
        return False

    def has_cwe(self, cwe_id: str) -> bool:
        del cwe_id  # required by the IntelLookup protocol's signature
        return False

    def has_attack(self, technique_id: str) -> bool:
        del technique_id  # required by the IntelLookup protocol's signature
        return False

    def kev(self, cve_id: str) -> bool | None:
        del cve_id  # required by the IntelLookup protocol's signature
        return UNKNOWN

    def epss(self, cve_id: str) -> float | None:
        del cve_id  # required by the IntelLookup protocol's signature
        return UNKNOWN

    def snapshot_age_days(self) -> float | None:
        return None


class LocalIntel:
    """Intel backed by SQLite at ``settings.data_dir / "intel.db"``.

    Tables: ``cve(id PRIMARY KEY, published, cvss_vector, description)``,
    ``kev(id PRIMARY KEY, added)``, ``epss(id PRIMARY KEY, score, percentile, date)``,
    ``cwe(id PRIMARY KEY, name)``, ``attack(id PRIMARY KEY, name)``,
    ``meta(key PRIMARY KEY, value)``. A corrupt file raises ``IntelUnavailable``.

    ``meta`` rows whose key ends in ``_fetched`` hold the Unix time a snapshot was
    downloaded; the oldest one sets ``snapshot_age_days``.
    """

    SCHEMA = """
        CREATE TABLE IF NOT EXISTS cve(id TEXT PRIMARY KEY, published TEXT, cvss_vector TEXT, description TEXT);
        CREATE TABLE IF NOT EXISTS kev(id TEXT PRIMARY KEY, added TEXT);
        CREATE TABLE IF NOT EXISTS epss(id TEXT PRIMARY KEY, score REAL, percentile REAL, date TEXT);
        CREATE TABLE IF NOT EXISTS cwe(id TEXT PRIMARY KEY, name TEXT);
        CREATE TABLE IF NOT EXISTS attack(id TEXT PRIMARY KEY, name TEXT);
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
    """
    FETCHED_SUFFIX = "_fetched"

    def __init__(self, path: Path) -> None:
        self._path = path

    @classmethod
    def open(cls, path: Path) -> LocalIntel:
        """Open the database, creating the schema when the file or tables are missing."""
        intel = cls(path)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise IntelUnavailable(f"Cannot create intel directory for {path}: {exc}") from exc
        intel._run(lambda conn: conn.executescript(cls.SCHEMA), writable=True)
        return intel

    def _run(self, work: Callable[[sqlite3.Connection], T], *, writable: bool = False) -> T:
        """Run ``work`` on a short-lived connection, turning SQLite failures into IntelUnavailable.

        Reads open the file read-only, so a vanished or replaced file is an error, not a new empty database.
        """
        try:
            target = str(self._path) if writable else f"{self._path.resolve().as_uri()}?mode=ro"
            with closing(sqlite3.connect(target, uri=not writable)) as conn:
                result = work(conn)
                if writable:
                    conn.commit()
                return result
        except sqlite3.Error as exc:
            raise IntelUnavailable(f"Intel database {self._path} is unusable: {exc}") from exc

    def _one(self, sql: str, key: str) -> tuple[Any, ...] | None:
        row: tuple[Any, ...] | None = self._run(lambda c: c.execute(sql, (key.strip().upper(),)).fetchone())
        return row

    def has_cve(self, cve_id: str) -> bool:
        return self._one("SELECT 1 FROM cve WHERE id = ?", cve_id) is not None

    def has_cwe(self, cwe_id: str) -> bool:
        return self._one("SELECT 1 FROM cwe WHERE id = ?", cwe_id) is not None

    def has_attack(self, technique_id: str) -> bool:
        return self._one("SELECT 1 FROM attack WHERE id = ?", technique_id) is not None

    def kev(self, cve_id: str) -> bool | None:
        if self._one("SELECT 1 FROM kev WHERE id = ?", cve_id) is not None:
            return True
        has_snapshot = self._run(lambda c: c.execute("SELECT 1 FROM kev LIMIT 1").fetchone())
        return False if has_snapshot else None

    def epss(self, cve_id: str) -> float | None:
        row = self._one("SELECT score FROM epss WHERE id = ?", cve_id)
        return None if row is None or row[0] is None else float(row[0])

    def snapshot_age_days(self) -> float | None:
        rows = self._run(
            lambda c: c.execute(
                "SELECT value FROM meta WHERE key LIKE ? ESCAPE '\\'", (f"%\\{self.FETCHED_SUFFIX}",)
            ).fetchall()
        )
        stamps: list[float] = []
        for (value,) in rows:
            try:
                stamp = float(value)
            except (TypeError, ValueError):
                continue
            if math.isfinite(stamp):
                stamps.append(stamp)
        return max(0.0, time.time() - min(stamps)) / 86400 if stamps else None
