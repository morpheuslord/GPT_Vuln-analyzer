"""Shared builder the web tools (tls, http, jwt) use to assemble a ``DeterministicReport``.

It keeps fact IDs unique, caps runaway fact counts, and makes sure a finding can never
cite a fact that was dropped, so the report's own validation always passes. It also carries
the report's coverage record: a tool sets it with ``cover``; without one, ``build`` says what
the builder itself summarised (facts, findings, skipped checks) so a report is never silent.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from pydantic import JsonValue

from gva.core.evidence import Coverage, CoverageItem, DeterministicReport, DetFinding, Fact, Severity

_UNSAFE_ID = re.compile(r"[^A-Za-z0-9_.-]")


class ReportBuilder:
    """Collects facts, findings, warnings and skipped checks for one tool run."""

    def __init__(self, tool: str, subject: str, source: str, max_facts: int = 600) -> None:
        self.tool = tool
        self.subject = subject
        self.source = source
        self.max_facts = max_facts
        self._facts: dict[str, Fact] = {}
        self._findings: list[DetFinding] = []
        self._warnings: list[str] = []
        self._skipped: list[str] = []
        self._capped = False
        self._dropped = 0
        self._coverage: Coverage | None = None

    @staticmethod
    def safe_id(text: str, limit: int = 60) -> str:
        """Make attacker-influenced text usable inside a fact ID."""
        return _UNSAFE_ID.sub("_", text)[:limit]

    def fact(self, fact_id: str, kind: str, value: JsonValue, raw_span: str | None = None) -> str | None:
        """Add a fact. Returns its ID, or ``None`` when the cap was hit (a warning is recorded once)."""
        fact_id = self.safe_id(fact_id, 120)
        if fact_id in self._facts:
            return fact_id
        if len(self._facts) >= self.max_facts:
            self._dropped += 1
            if not self._capped:
                self._capped = True
                self._warnings.append(f"more than {self.max_facts} facts; the rest were left out")
            return None
        self._facts[fact_id] = Fact(
            fact_id=fact_id, kind=kind, subject=self.subject, value=value, source=self.source, raw_span=raw_span
        )
        return fact_id

    def finding(
        self,
        rule_id: str,
        rule_source: str,
        title: str,
        severity: Severity,
        refs: Iterable[str | None],
        *,
        description: str = "",
        remediation: str = "",
        confidence: float = 0.95,
        cwe: str | None = None,
        cves: Iterable[str] = (),
    ) -> None:
        """Add a deterministic finding tied to the facts that justify it."""
        self._findings.append(
            DetFinding(
                rule_id=rule_id,
                rule_source=rule_source,
                rule_version="1",
                title=title,
                description=description,
                severity=severity,
                subject=self.subject,
                fact_refs=[r for r in refs if r in self._facts],
                rule_confidence=confidence,
                cwe=cwe,
                cves=list(cves),
                remediation=remediation,
            )
        )

    def warn(self, text: str) -> None:
        self._warnings.append(text)

    def skip(self, text: str) -> None:
        """Record a check that could not run, so absence of a finding is never read as a pass."""
        if text not in self._skipped:
            self._skipped.append(text)

    def has_fact(self, fact_id: str) -> bool:
        return fact_id in self._facts

    def cover(self, coverage: Coverage) -> None:
        """Set what the tool examined; it replaces the builder's own summary."""
        self._coverage = coverage

    def summary_coverage(self) -> Coverage:
        """What this builder summarised, for a tool that did not describe its own input."""
        kept = len(self._facts)
        items = [
            CoverageItem(label="facts recorded", value=f"{kept:,}"),
            CoverageItem(label="findings", value=f"{len(self._findings):,}"),
            CoverageItem(label="checks skipped", value=f"{len(self._skipped):,}"),
        ]
        if self._dropped:
            items.append(
                CoverageItem(label="facts left out", value=f"{self._dropped:,} over the cap of {self.max_facts:,}")
            )
        return Coverage(
            summary=f"{self.tool} recorded {kept:,} fact(s) and raised {len(self._findings):,} finding(s).",
            items=items,
        )

    def build(self) -> DeterministicReport:
        return DeterministicReport(
            tool=self.tool,
            subject=self.subject,
            facts=list(self._facts.values()),
            findings=self._findings,
            warnings=self._warnings,
            checks_skipped=self._skipped,
            coverage=self._coverage or self.summary_coverage(),
        )
