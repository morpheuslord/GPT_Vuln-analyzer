"""The report writer contract. Concrete writers live next to this file, one format each.

Every writer renders the same ``RunResult`` (plus an optional ``Diff``) to text and treats all
finding text as hostile: Markdown escapes pipes, backticks and leading ``#``; HTML autoescapes.

Owned by Foundation Task 11.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from gva.errors import ConfigError

if TYPE_CHECKING:
    from gva.core.results import Diff, RunResult
    from gva.report.coverage import CoverageView


class ReportWriter(ABC):
    """Renders a run to one output format."""

    format: ClassVar[str]
    extension: ClassVar[str]

    def __init__(self, *, coverage: bool | None = None) -> None:
        """``coverage`` adds the "What was analysed" section; None follows
        ``[settings.coverage].in_reports`` (on when the settings cannot be read)."""
        self.coverage = coverage

    def include_coverage(self) -> bool:
        """Whether this writer adds the "What was analysed" section."""
        if self.coverage is not None:
            return self.coverage
        from gva.settings import load_settings

        try:
            return load_settings().coverage.in_reports
        except ConfigError:
            return True

    def coverage_views(self, result: RunResult) -> list[CoverageView]:
        """What each report of the run analysed, or nothing when the section is turned off."""
        if not self.include_coverage():
            return []
        from gva.report.coverage import views

        return views(result)

    @staticmethod
    def coverage_record(view: CoverageView) -> dict[str, Any]:
        """One report's coverage as plain JSON data, sample lines masked and cleaned."""
        from gva.report import coverage as cov

        data = view.coverage
        return {
            "tool": view.tool,
            "subject": view.subject,
            "finding_count": view.finding_count,
            "summary": cov.summary_line(view),
            "items": [{"label": cov.clean(i.label, 80), "value": cov.clean(i.value)} for i in data.items],
            "sample": cov.sample_lines(data, len(data.sample)),
            "empty_reason": cov.clean(data.empty_reason) if data.empty_reason else None,
            "stored": data.stored,
            "fallback": view.fallback,
        }

    @staticmethod
    def attribution(finding: Any) -> str:
        """ "Rule: <title> by <author>, <source> (<licence>)" for a rule GVA did not write, else an empty string."""
        det = getattr(finding, "det_finding", None)
        return det.attribution if det is not None else ""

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
