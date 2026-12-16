"""Markdown report: summary table, a section per reconciliation state, hypotheses and the diff.

All cell text escapes ``|``, backticks and a leading ``#``.

Owned by Foundation Task 11.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from gva.report.base import ReportWriter

if TYPE_CHECKING:
    from gva.core.results import Diff, RunResult


class MarkdownWriter(ReportWriter):
    """Human-readable report for pull requests and CI summaries."""

    format = "markdown"
    extension = "md"

    def render(self, result: RunResult, diff: Diff | None) -> str:
        raise NotImplementedError("Task 11")
