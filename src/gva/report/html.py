"""Standalone HTML report rendered with Jinja2 (``autoescape=True``, no external assets).

The template is ``gva/report/templates/report.html.j2``.

Owned by Foundation Task 11.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from jinja2 import Environment, FileSystemLoader

from gva.core.findings import ReconciliationState
from gva.report.base import ReportWriter

if TYPE_CHECKING:
    from gva.core.results import Diff, RunResult


class HtmlWriter(ReportWriter):
    """Single-file HTML report."""

    format = "html"
    extension = "html"
    TEMPLATE = "report.html.j2"

    def __init__(self) -> None:
        self._env = Environment(
            loader=FileSystemLoader(Path(__file__).parent / "templates"),
            autoescape=True,
            trim_blocks=True,
            lstrip_blocks=True,
        )

    def render(self, result: RunResult, diff: Diff | None) -> str:
        findings = result.ledger.findings
        groups = [(s.value, [f for f in findings if f.state is s]) for s in ReconciliationState]
        return self._env.get_template(self.TEMPLATE).render(
            result=result,
            groups=[(name, items) for name, items in groups if items],
            hypotheses=result.ledger.hypotheses,
            diff=diff,
            errors=self.errors(result),
            finding_count=len(findings),
        )
