"""JSON report: ``{"schema": "gva.report/1", "run", "findings", "hypotheses", "diff", "errors"}``.

Owned by Foundation Task 11.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from gva.report.base import ReportWriter

if TYPE_CHECKING:
    from gva.core.results import Diff, RunResult


class JsonWriter(ReportWriter):
    """Machine-readable report. ``diff`` is ``null`` when no diff was computed."""

    format = "json"
    extension = "json"

    def render(self, result: RunResult, diff: Diff | None) -> str:
        raise NotImplementedError("Task 11")
