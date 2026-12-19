"""JSON report: ``{"schema": "gva.report/1", "run", "findings", "hypotheses", "diff", "errors", "coverage"}``.

``coverage`` lists what each tool analysed (empty when ``[settings.coverage].in_reports`` is off).
A finding from a rule GVA did not write carries its credit in ``det_finding.attribution``.

Owned by Foundation Task 11.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from gva.report.base import ReportWriter

if TYPE_CHECKING:
    from gva.core.results import Diff, RunResult


class JsonWriter(ReportWriter):
    """Machine-readable report. ``diff`` is ``null`` when no diff was computed."""

    format = "json"
    extension = "json"
    SCHEMA = "gva.report/1"

    def render(self, result: RunResult, diff: Diff | None) -> str:
        document = {
            "schema": self.SCHEMA,
            "run": {
                "run_id": result.run_id,
                "kind": result.kind,
                "name": result.name,
                "started": result.started.isoformat(),
                "finished": result.finished.isoformat(),
            },
            "findings": [f.model_dump(mode="json") for f in result.ledger.findings],
            "hypotheses": [f.model_dump(mode="json") for f in result.ledger.hypotheses],
            "diff": diff.model_dump(mode="json") if diff else None,
            "errors": self.errors(result),
            "coverage": [self.coverage_record(view) for view in self.coverage_views(result)],
        }
        return json.dumps(document, indent=2, ensure_ascii=False)
