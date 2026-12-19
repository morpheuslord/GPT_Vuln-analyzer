"""Markdown report: summary table, a section per reconciliation state, hypotheses and the diff.

All cell text escapes ``|``, backticks and a leading ``#``.

Owned by Foundation Task 11.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from gva.core.findings import Finding, ReconciliationState
from gva.report.base import ReportWriter

if TYPE_CHECKING:
    from gva.core.results import Diff, RunResult


class MarkdownWriter(ReportWriter):
    """Human-readable report for pull requests and CI summaries."""

    format = "markdown"
    extension = "md"
    TABLE_HEAD = "| Severity | Title | Subject | Rule | Origin |\n| --- | --- | --- | --- | --- |"

    @staticmethod
    def escape(text: str) -> str:
        """Make untrusted text safe inside a table cell or heading."""
        flat = re.sub(r"\s+", " ", text).strip()
        flat = re.sub(r"([\\|`<>\[\]])", r"\\\1", flat)
        return re.sub(r"^(#+)", lambda m: "\\" + m.group(1), flat)

    def render(self, result: RunResult, diff: Diff | None) -> str:
        findings = result.ledger.findings
        lines = [f"# GVA report: {self.escape(result.name)}", ""]
        lines += [
            f"- Run: `{self.file_stem(result.run_id)}` ({result.kind})",
            f"- Started: {result.started.isoformat()}",
            f"- Finished: {result.finished.isoformat()}",
            "",
            "## Summary",
            "",
            f"{len(findings)} finding(s), {len(result.ledger.hypotheses)} hypothesis(es).",
            "",
            "| Severity | Count |",
            "| --- | --- |",
        ]
        for severity in sorted({f.severity for f in findings}, reverse=True):
            lines.append(f"| {severity.name} | {sum(f.severity == severity for f in findings)} |")
        lines.append("")
        lines += self.coverage_section(result)

        for state in ReconciliationState:
            group = [f for f in findings if f.state is state]
            if group:
                lines += [f"## {state.value}", "", *self.table(group), "", *self.analyses(group), ""]

        if result.ledger.hypotheses:
            lines += ["## Hypotheses", "", "Unverified model suggestions. They never fail a gate.", ""]
            lines += [*self.table(result.ledger.hypotheses), "", *self.analyses(result.ledger.hypotheses), ""]

        if diff:
            lines += ["## Changes since last run", ""]
            for label, group in (("New", diff.new), ("Unchanged", diff.unchanged), ("Resolved", diff.resolved)):
                lines.append(f"### {label} ({len(group)})")
                lines.append("")
                if group:
                    lines += [*self.table(group), ""]

        errors = self.errors(result)
        if errors:
            lines += ["## Errors", ""]
            lines += [f"- {self.escape(key)}: {self.escape(value)}" for key, value in errors.items()]
            lines.append("")
        return "\n".join(lines)

    def coverage_section(self, result: RunResult) -> list[str]:
        """``## What was analysed``: per report its summary, counts, sample lines and dry-run note."""
        from gva.report import coverage as cov

        views = self.coverage_views(result)
        if not views:
            return []
        empty = not result.ledger.findings
        lines = [f"## {cov.HEADING}", ""]
        for view in views:
            lines += [f"### {self.escape(view.tool)} on {self.escape(view.subject or 'no subject')}", ""]
            lead = cov.no_findings_line(view) if empty else cov.summary_line(view)
            lines += [self.escape(lead), ""]
            if view.coverage.empty_reason and view.coverage.summary:
                lines += [f"Nothing was analysed: {self.escape(cov.clean(view.coverage.empty_reason))}", ""]
            items = cov.item_lines(view.coverage)
            if items:
                lines += [f"- {self.escape(line)}" for line in items] + [""]
            samples = cov.sample_lines(view.coverage, len(view.coverage.sample))
            if samples:
                lines += ["Sample (redacted):", ""] + [f"- {self.escape(line)}" for line in samples] + [""]
            if not view.coverage.stored:
                lines += [f"**{cov.DRY_RUN_TEXT}.**", ""]
        return lines

    def analyses(self, findings: list[Finding]) -> list[str]:
        """Per finding: the deterministic note and each provider view, side by side."""
        lines: list[str] = []
        for f in findings:
            lines.append(f"- **{self.escape(f.title)}** ({f.state.value})")
            if f.det_finding:
                det = f.det_finding
                lines.append(f"  - Deterministic: {self.escape(det.rule_id)}: {self.escape(det.title)}")
                if det.description:
                    lines.append(f"    {self.escape(det.description)}")
                credit = self.attribution(f)
                if credit:
                    lines.append(f"  - {self.escape(credit)}")
            else:
                lines.append("  - Deterministic: no rule fired")
            confidence = f.confidence.llm_verbalized
            for view in f.llm_views:
                stance = view.stance.value if view.stance else "none"
                score = "" if confidence is None else f", confidence {confidence:.2f}"
                lines.append(f"  - LLM {self.escape(view.label)}: {stance}{score}: {self.escape(view.justification)}")
            lines.append(f"  - Verification: {f.verification.value}; needs review: {'yes' if f.needs_review else 'no'}")
        return lines

    def table(self, findings: list[Finding]) -> list[str]:
        rows = [self.TABLE_HEAD]
        for f in findings:
            cells = [f.severity.name, f.title, f.subject, f.rule_id or "GVA-LLM", f.origin.value]
            rows.append("| " + " | ".join(self.escape(c) for c in cells) + " |")
        return rows
