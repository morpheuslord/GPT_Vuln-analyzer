"""What each tool analysed, in a form every interface and report can show.

``describe`` returns a report's own ``Coverage`` or, when a tool left it empty, one built from
the report itself (tool, subject, facts by kind, warnings, checks skipped), so every report says
something about its input. The text helpers here are shared by the CLI, the TUI, the API and the
report writers, so they all word an empty result and a dry run the same way.

Sample lines are untrusted target text. ``clean_sample`` masks secrets with the ingest
``SecretMasker`` and then runs the quarantine ``Normaliser`` (no escape sequences, no invisible
or bidi characters, one line, capped length). They are only ever displayed, never sent to a model.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING

from gva.core.evidence import COVERAGE_SAMPLE_LIMIT, COVERAGE_TEXT_LIMIT, Coverage, CoverageItem
from gva.ingest.redact import SecretMasker
from gva.llm.quarantine import Normaliser

if TYPE_CHECKING:
    from gva.core.evidence import DeterministicReport
    from gva.core.results import RunResult

__all__ = [
    "DRY_RUN_TEXT",
    "CoverageView",
    "clean",
    "clean_sample",
    "cleaned",
    "describe",
    "fallback",
    "item_lines",
    "no_findings_line",
    "sample_lines",
    "summary_line",
    "text_block",
    "views",
]

DRY_RUN_TEXT = "Dry run: nothing was stored"
HEADING = "What was analysed"
_WHITESPACE = re.compile(r"\s+")
# Fact kinds listed by name in a fallback summary before the rest are counted as "others".
_KIND_LIMIT = 6


_NORMALISER = Normaliser(COVERAGE_TEXT_LIMIT * 2)
_MASKER = SecretMasker()


def clean(text: object, limit: int = COVERAGE_TEXT_LIMIT * 2) -> str:
    """Untrusted text as one plain line: no escapes, invisible or control characters, capped."""
    flat = _WHITESPACE.sub(" ", _NORMALISER.normalise(str(text)).text).strip()
    return flat if len(flat) <= limit else flat[: limit - 1] + "\u2026"


def clean_sample(text: str) -> str:
    """One sample line with secrets masked, then cleaned like any other untrusted text."""
    return clean(_MASKER.mask_text(text), COVERAGE_TEXT_LIMIT)


def _count(n: int, one: str, many: str | None = None) -> str:
    return f"{n:,} {one if n == 1 else (many or one + 's')}"


def fallback(report: DeterministicReport) -> Coverage:
    """A coverage record built from the report when the tool did not fill one in."""
    kinds = Counter(fact.kind for fact in report.facts)
    named = kinds.most_common(_KIND_LIMIT)
    kind_text = ", ".join(f"{kind} ({n:,})" for kind, n in named)
    others = sum(kinds.values()) - sum(n for _, n in named)
    if others:
        kind_text += f", others ({others:,})"
    # The tool and subject travel with the view (and head every display), so they are not items.
    items = [CoverageItem(label="facts", value=f"{len(report.facts):,}")]
    if kind_text:
        items.append(CoverageItem(label="fact kinds", value=kind_text[:COVERAGE_TEXT_LIMIT]))
    items.append(CoverageItem(label="rule findings", value=f"{len(report.findings):,}"))
    if report.warnings:
        items.append(CoverageItem(label="warnings", value=clean("; ".join(report.warnings), COVERAGE_TEXT_LIMIT)))
    if report.checks_skipped:
        skipped = clean("; ".join(report.checks_skipped), COVERAGE_TEXT_LIMIT)
        items.append(CoverageItem(label="checks skipped", value=skipped))
    subject = clean(report.subject, 200) or "no subject"
    summary = f"{_count(len(report.facts), 'fact')} about {subject}"
    if kinds:
        summary += f" ({kind_text})"
    reason = None
    if not report.facts:
        reason = clean(report.warnings[0], COVERAGE_TEXT_LIMIT) if report.warnings else "the tool reported no facts"
    return Coverage(summary=summary[: COVERAGE_TEXT_LIMIT * 2], items=items, empty_reason=reason)


def describe(report: DeterministicReport) -> Coverage:
    """The report's own coverage, or a fallback built from it when the tool left it empty."""
    coverage = getattr(report, "coverage", None)
    if isinstance(coverage, Coverage) and not coverage.is_empty:
        return coverage
    built = fallback(report)
    if isinstance(coverage, Coverage):
        built.stored = coverage.stored
    return built


@dataclass(frozen=True)
class CoverageView:
    """One report's coverage, ready to display: who analysed what, and what it found."""

    tool: str
    subject: str
    coverage: Coverage
    finding_count: int
    fallback: bool


def views(result: RunResult) -> list[CoverageView]:
    """A display view for each deterministic report of a run, in order."""
    shown: list[CoverageView] = []
    for report in result.reports:
        own = getattr(report, "coverage", None)
        shown.append(
            CoverageView(
                tool=clean(report.tool, 120),
                subject=clean(report.subject, 300),
                coverage=describe(report),
                finding_count=len(report.findings),
                fallback=not isinstance(own, Coverage) or own.is_empty,
            )
        )
    return shown


def summary_line(view: CoverageView) -> str:
    """One line: the summary, or why nothing was analysed."""
    coverage = view.coverage
    if coverage.summary:
        return clean(coverage.summary)
    if coverage.empty_reason:
        return f"nothing was analysed: {clean(coverage.empty_reason)}"
    return f"{view.tool} on {view.subject or 'no subject'}"


def item_lines(coverage: Coverage) -> list[str]:
    """``label: value`` for every item, cleaned."""
    return [f"{clean(item.label, 80)}: {clean(item.value, COVERAGE_TEXT_LIMIT)}" for item in coverage.items]


def sample_lines(coverage: Coverage, limit: int) -> list[str]:
    """Up to ``limit`` sample lines (at most ``COVERAGE_SAMPLE_LIMIT``), secrets masked and cleaned."""
    limit = max(0, min(limit, COVERAGE_SAMPLE_LIMIT))
    return [clean_sample(line) for line in coverage.sample[:limit]]


def cleaned(coverage: Coverage, samples: int) -> Coverage:
    """A copy safe to send to a client: every text cleaned, at most ``samples`` masked sample lines."""
    return Coverage(
        summary=clean(coverage.summary),
        items=[
            CoverageItem(label=clean(i.label, 80), value=clean(i.value, COVERAGE_TEXT_LIMIT)) for i in coverage.items
        ],
        sample=sample_lines(coverage, samples),
        empty_reason=clean(coverage.empty_reason) if coverage.empty_reason else None,
        stored=coverage.stored,
    )


def no_findings_line(view: CoverageView) -> str:
    """``No findings in <tool> on <subject>: <summary>``."""
    where = f"{view.tool} on {view.subject}" if view.subject else view.tool
    return f"No findings in {where}: {summary_line(view)}"


def text_block(view: CoverageView, samples: int, *, empty: bool = False) -> list[str]:
    """Plain lines for one report: a heading (or the no-findings line), items, samples, dry run.

    ``empty`` says the whole run found nothing, so the block opens with "No findings in ...".
    """
    coverage = view.coverage
    if empty:
        lines = [no_findings_line(view)]
    else:
        lines = [f"{HEADING} ({view.tool} on {view.subject or 'no subject'}): {summary_line(view)}"]
    if coverage.empty_reason and coverage.summary:
        lines.append(f"  nothing was analysed: {clean(coverage.empty_reason)}")
    lines += [f"  {line}" for line in item_lines(coverage)]
    picked = sample_lines(coverage, samples)
    if picked:
        lines.append("  sample:")
        lines += [f"    {line}" for line in picked]
    if not coverage.stored:
        lines.append(f"  {DRY_RUN_TEXT}")
    return lines
