"""The rules log: one JSON line for everything the rule engine fetches, keeps, skips or runs.

The owner's rule is that the user always knows what happened. So every step writes here
(``<data_dir>/rules/rules.log``, rotated by size), goes to the ``gva.rules.<kind>`` logger,
and, when a command attaches a printer, is shown on screen as it happens.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from gva.settings import Settings

__all__ = ["RulesLog"]

LEVELS = {"debug": logging.DEBUG, "info": logging.INFO, "warning": logging.WARNING, "error": logging.ERROR}


class RulesLog:
    """Appends events to a size-rotated JSON-lines file and echoes them to a printer."""

    def __init__(self, path: Path, max_bytes: int = 5_000_000, backups: int = 3) -> None:
        self.path = Path(path)
        self.max_bytes = max(1024, int(max_bytes))
        self.backups = max(0, int(backups))
        self._printer: Callable[[str], None] | None = None
        self._verbose = False
        self._lock = threading.Lock()

    @classmethod
    def default(cls, settings: Settings) -> RulesLog:
        return cls(settings.rules.dir(settings) / "rules.log")

    def attach(self, printer: Callable[[str], None], verbose: bool = False) -> None:
        """Show events on screen as well; debug events only when ``verbose``."""
        self._printer = printer
        self._verbose = verbose

    def event(self, kind: str, message: str, *, level: str = "info", **data: Any) -> None:
        """Record one step. ``kind`` is the area (fetch, extract, index, install, load, compile, run...)."""
        level = level if level in LEVELS else "info"
        entry = {"time": datetime.now(UTC).isoformat(), "kind": kind, "level": level, "message": message[:2000]}
        entry.update({key: self._plain(value) for key, value in data.items()})
        logging.getLogger(f"gva.rules.{kind}").log(LEVELS[level], message)
        line = json.dumps(entry, ensure_ascii=False, default=str)
        with self._lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self._rotate(len(line) + 1)
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
            except OSError as exc:
                logging.getLogger("gva.rules").warning("could not write the rules log: %s", exc)
        if self._printer is not None and (level != "debug" or self._verbose):
            prefix = "" if level == "info" else f"{level}: "
            self._printer(f"{prefix}{message}")

    def detail(self, kind: str, message: str, **data: Any) -> None:
        """A per-rule note (one line per skipped rule). Kept off the file unless the caller asked for verbose.

        Thousands of these would push the fetch and install lines (url, hash, licence) out of the rotating
        file, so an ordinary ingest writes only the per-source summaries.
        """
        if self._verbose:
            self.event(kind, message, level="debug", **data)

    def tail(
        self, n: int = 50, kind: str | None = None, source: str | None = None, level: str | None = None
    ) -> list[dict[str, Any]]:
        """The last ``n`` events matching the filters, oldest first, across rotated files."""
        if n <= 0:
            return []
        found: list[dict[str, Any]] = []
        for path in [self._backup(i) for i in range(self.backups, 0, -1)] + [self.path]:
            if not path.is_file():
                continue
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for raw in handle:
                    try:
                        entry = json.loads(raw)
                    except ValueError:
                        continue
                    if not isinstance(entry, dict):
                        continue
                    if kind and entry.get("kind") != kind:
                        continue
                    if source and entry.get("source") != source:
                        continue
                    if level and entry.get("level") != level:
                        continue
                    found.append(entry)
        return found[-n:]

    def _backup(self, index: int) -> Path:
        return self.path.with_name(f"{self.path.name}.{index}")

    def _rotate(self, incoming: int) -> None:
        try:
            size = self.path.stat().st_size
        except OSError:
            return
        if size + incoming <= self.max_bytes:
            return
        if self.backups == 0:
            self.path.unlink(missing_ok=True)
            return
        self._backup(self.backups).unlink(missing_ok=True)
        for index in range(self.backups - 1, 0, -1):
            older = self._backup(index)
            if older.exists():
                os.replace(older, self._backup(index + 1))
        os.replace(self.path, self._backup(1))

    @staticmethod
    def _plain(value: Any) -> Any:
        if isinstance(value, str | int | float | bool) or value is None:
            return value
        if isinstance(value, list | tuple):
            return [RulesLog._plain(item) for item in value][:200]
        if isinstance(value, dict):
            return {str(k): RulesLog._plain(v) for k, v in list(value.items())[:200]}
        return str(value)
