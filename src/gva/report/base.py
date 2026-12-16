"""The report writer contract. Concrete writers live next to this file, one format each.

Every writer renders the same ``RunResult`` (plus an optional ``Diff``) to text and treats all
finding text as hostile: Markdown escapes pipes, backticks and leading ``#``; HTML autoescapes.

Owned by Foundation Task 11.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

if TYPE_CHECKING:
    from gva.core.results import Diff, RunResult


class ReportWriter(ABC):
    """Renders a run to one output format."""

    format: ClassVar[str]
    extension: ClassVar[str]

    @abstractmethod
    def render(self, result: RunResult, diff: Diff | None) -> str:
        """The whole report as text."""

    def write(self, result: RunResult, diff: Diff | None, out_dir: Path) -> Path:
        """Render and save to ``out_dir / f"gva-{run_id}.{extension}"``, creating ``out_dir``.

        Returns the file path. An unwritable directory raises ``ConfigError``.
        """
        raise NotImplementedError("Task 11")
