"""The small, verdict-free view of a log scan that a model may see.

Logs carry the highest injection exposure, so the pack is deliberately small: a handful
of groups and templates with exact counts, and the rest behind lookups. Severity and its
reason are removed; the model sees only whether a group is borderline.
"""

from __future__ import annotations

from gva.core.evidence import DeterministicReport, DetFinding, EvidencePack, Fact
from gva.llm.quarantine import Quarantine


class LogsEvidenceBuilder:
    """Caps, strips verdicts and hides subjects before quarantine sees the report."""

    MAX_GROUPS = 40
    MAX_TEMPLATES = 20
    MAX_SUPPRESSED = 20
    HIDDEN_KEYS = ("severity", "reason")

    def view(self, report: DeterministicReport) -> DeterministicReport:
        """The capped, verdict-free report a model sees.

        Subjects become ``input``: a group subject holds its raw key (an address, a host or
        a signature), and quarantine pseudonymises fact values and spans but not subjects.
        The key is still in the value, where quarantine does clean it.
        """
        by_kind: dict[str, list[Fact]] = {}
        for fact in report.facts:
            by_kind.setdefault(fact.kind, []).append(fact)
        caps = {
            "logs.group": self.MAX_GROUPS,
            "logs.template": self.MAX_TEMPLATES,
            "logs.suppressed_group": self.MAX_SUPPRESSED,
        }
        facts: list[Fact] = list(by_kind.get("logs.totals", []))
        omitted = 0
        for kind, cap in caps.items():
            chosen = by_kind.get(kind, [])[:cap]
            omitted += len(by_kind.get(kind, [])) - len(chosen)
            for fact in chosen:
                if kind == "logs.group" and isinstance(fact.value, dict):
                    fact = fact.model_copy(
                        update={"value": {k: v for k, v in fact.value.items() if k not in self.HIDDEN_KEYS}}
                    )
                facts.append(fact)
        if omitted:
            facts.append(
                Fact(
                    fact_id="logs-more",
                    kind="logs.overflow",
                    subject="input",
                    value=f"{omitted} more groups or templates; call get_group or get_template_examples",
                    source="logs",
                )  # fmt: skip
            )
        facts = [fact.model_copy(update={"subject": "input"}) for fact in facts]
        return DeterministicReport(tool=report.tool, subject=report.subject, facts=facts, findings=[])

    def build(
        self, report: DeterministicReport, untrusted: dict[str, str], quarantine: Quarantine, instructions: str
    ) -> tuple[EvidencePack, list[DetFinding]]:
        """Quarantine the view, with only the spans of facts that made it into the view."""
        view = self.view(report)
        shown = {f.fact_id for f in view.facts}
        return quarantine.build(view, {k: v for k, v in untrusted.items() if k in shown}, instructions)
