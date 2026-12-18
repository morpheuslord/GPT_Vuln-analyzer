"""Turns a ``LogScan`` into facts and deterministic findings."""

from __future__ import annotations

from datetime import date

from gva.core.evidence import DetFinding, Fact, Severity
from gva.tools.logs.collector import LogScan
from gva.tools.logs.grouping import ActionGroup
from gva.tools.logs.severity import SeverityPolicy, SeverityVerdict
from gva.tools.logs.suppression import FalsePositiveList


class LogChecks:
    """Scores and suppresses groups, then writes every result down as a fact."""

    RULE_SOURCE = "gva.logs"
    RULE_VERSION = "1"
    MAX_GROUP_FACTS = 1000
    MAX_TEMPLATE_FACTS = 300

    def __init__(self, scan: LogScan, fps: FalsePositiveList, policy: SeverityPolicy | None = None) -> None:
        self.scan = scan
        self.fps = fps
        self.policy = policy or SeverityPolicy()
        self.warnings: list[str] = list(scan.warnings)
        self.facts: list[Fact] = []
        self.findings: list[DetFinding] = []

    def ranked_groups(self) -> list[tuple[ActionGroup, SeverityVerdict]]:
        """Groups with their verdicts, most severe and biggest first."""
        pairs = [(g, self.policy.score(g)) for g in (ActionGroup.model_validate(d) for d in self.scan.groups)]
        return sorted(pairs, key=lambda p: (-p[1].severity, -p[0].count, p[0].group_id))

    def run(self, as_of: date | None = None) -> tuple[list[Fact], list[DetFinding], list[str]]:
        day = as_of or self.scan.as_of
        groups = self.ranked_groups()
        suppressed = self._groups(groups, day)
        self._totals(len(groups), suppressed)
        self._templates()
        return self.facts, self.findings, self.warnings

    def _fact(self, fact_id: str, kind: str, subject: str, value: object) -> str:
        self.facts.append(Fact(fact_id=fact_id, kind=kind, subject=subject, value=value, source="logs"))  # type: ignore[arg-type]
        return fact_id

    def _groups(self, ranked: list[tuple[ActionGroup, SeverityVerdict]], day: date) -> int:
        suppressed = shown = 0
        for group, verdict in ranked:
            subject = f"{group.key_kind}:{group.key}"
            decision = self.fps.matches(group, day)
            if decision and verdict.severity >= Severity.HIGH:
                decision = decision.model_copy(update={"overridden": True})  # suppression never hides a high
            value = group.model_dump(mode="json", exclude={"samples"})
            if decision and not decision.overridden:
                suppressed += 1
                self._fact(f"logs-sup-{group.group_id}", "logs.suppressed_group", subject,
                           {**value, "rule_id": decision.rule_id, "reason": decision.reason})  # fmt: skip
                continue
            if decision:
                self.warnings.append(
                    f"suppression rule {decision.rule_id} ignored for {group.group_id}: it carries a critical signal"
                )
            if verdict.severity == Severity.INFO and not verdict.borderline:
                continue
            if shown >= self.MAX_GROUP_FACTS:
                self.warnings.append("more groups than the fact cap; the rest are only counted in the totals")
                break
            shown += 1
            ref = self._fact(
                f"logs-grp-{group.group_id}",
                "logs.group",
                subject,
                {
                    **value,
                    "severity": verdict.severity.name,
                    "reason": verdict.reason,
                    "borderline": verdict.borderline,
                },
            )
            if verdict.severity > Severity.INFO:
                strong = group.key_kind in ("community_id", "signature") or group.top_sev_hint is not None
                self.findings.append(
                    DetFinding(
                        rule_id="LOG-GRP-001",
                        rule_source=self.RULE_SOURCE,
                        rule_version=self.RULE_VERSION,
                        title=f"Log activity: {verdict.reason}",
                        severity=verdict.severity,
                        subject=subject,
                        fact_refs=[ref],
                        rule_confidence=0.9 if strong else 0.7,
                    )
                )
        return suppressed

    def _totals(self, group_count: int, suppressed: int) -> None:
        scan = self.scan
        unseen = [t for t in scan.templates if t.category is None]
        ref = self._fact(
            "logs-totals", "logs.totals", "input",
            {
                "lines_read": scan.lines, "records": scan.records, "malformed_lines": scan.malformed,
                "truncated_lines": scan.truncated_lines, "files": len(scan.files), "groups": group_count,
                "suppressed_groups": suppressed, "templates": len(scan.templates), "unseen_templates": len(unseen),
                "format_mix": dict(scan.format_mix), "complete": scan.complete,
            },
        )  # fmt: skip
        if unseen:
            self.findings.append(
                DetFinding(
                    rule_id="LOG-UNSEEN-001",
                    rule_source=self.RULE_SOURCE,
                    rule_version=self.RULE_VERSION,
                    title="Log message shapes with no known classification",
                    severity=Severity.INFO,
                    subject="input",
                    fact_refs=[ref],
                    rule_confidence=0.5,
                )
            )

    def _templates(self) -> None:
        ranked = sorted(self.scan.templates, key=lambda t: (-t.template.count, t.template.template_id))
        seen: set[str] = set()
        for item in ranked:
            t = item.template
            if t.template_id in seen:
                continue  # two clusters can end on the same pattern; one fact is enough
            if len(seen) >= self.MAX_TEMPLATE_FACTS:
                break
            seen.add(t.template_id)
            self._fact(
                f"logs-tpl-{t.template_id}", "logs.template", t.template_id,
                {"template_id": t.template_id, "pattern": t.pattern, "count": t.count, "first_line": t.first_line,
                 "category": item.category or "unseen", "label_source": item.label_source},
            )  # fmt: skip
