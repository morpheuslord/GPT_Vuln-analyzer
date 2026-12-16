"""The report writer contract. Concrete writers live next to this file, one format each.

Every writer renders the same ``RunResult`` (plus an optional ``Diff``) to text and treats all
finding text as hostile: Markdown escapes pipes, backticks and leading ``#``; HTML autoescapes.

Owned by Foundation Task 11.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from gva.errors import ConfigError

if TYPE_CHECKING:
    from gva.core.results import Diff, RunResult


class ReportWriter(ABC):
    """Renders a run to one output format."""

    format: ClassVar[str]
    extension: ClassVar[str]

    @staticmethod
    def errors(result: RunResult) -> dict[str, str]:
        """Run errors and ledger errors in one dict (run errors win on a clash)."""
        return {**result.ledger.errors, **result.errors}

    @staticmethod
    def file_stem(run_id: str) -> str:
        """The run id made safe for a file name, so a hostile id cannot leave the output dir."""
        return re.sub(r"[^A-Za-z0-9._-]", "_", run_id).lstrip(".") or "run"

    @abstractmethod
    def render(self, result: RunResult, diff: Diff | None) -> str:
        """The whole report as text."""

    def write(self, result: RunResult, diff: Diff | None, out_dir: Path) -> Path:
        """Render and save to ``out_dir / f"gva-{run_id}.{extension}"``, creating ``out_dir``.

        Returns the file path. An unwritable directory raises ``ConfigError``.
        """
        path = out_dir / f"gva-{self.file_stem(result.run_id)}.{self.extension}"
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
            path.write_text(self.render(result, diff), encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise ConfigError(f"cannot write report to {out_dir}: {exc}") from exc
        return path
