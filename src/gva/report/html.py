"""Standalone HTML report rendered with Jinja2 (``autoescape=True``, no external assets).

The template is ``gva/report/templates/report.html.j2``.

Owned by Foundation Task 11.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from gva.report.base import ReportWriter

if TYPE_CHECKING:
    from gva.core.results import Diff, RunResult


class HtmlWriter(ReportWriter):
    """Single-file HTML report."""

    format = "html"
    extension = "html"

    def render(self, result: RunResult, diff: Diff | None) -> str:
        raise NotImplementedError("Task 11")
