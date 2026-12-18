"""Standalone HTML report rendered with Jinja2 (``autoescape=True``, no external assets).

The template is ``gva/report/templates/report.html.j2``.

Owned by Foundation Task 11.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from jinja2 import Environment, FileSystemLoader

from gva.core.findings import ReconciliationState
from gva.report.base import ReportWriter

if TYPE_CHECKING:
    from gva.core.results import Diff, RunResult
    from gva.report.coverage import CoverageView


class HtmlWriter(ReportWriter):
    """Single-file HTML report."""

    format = "html"
    extension = "html"
    TEMPLATE = "report.html.j2"

    def __init__(self, *, coverage: bool | None = None) -> None:
        super().__init__(coverage=coverage)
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
            coverage=[self._coverage(view, not findings) for view in self.coverage_views(result)],
        )

    def _coverage(self, view: CoverageView, empty: bool) -> dict[str, Any]:
        """One report's section; the template autoescapes every value."""
        from gva.report import coverage as cov

        record = self.coverage_record(view)
        record["lead"] = cov.no_findings_line(view) if empty else record["summary"]
        reason = view.coverage.empty_reason
        record["reason_line"] = cov.clean(reason) if reason and view.coverage.summary else None
        record["dry_run"] = cov.DRY_RUN_TEXT if not view.coverage.stored else None
        return record
