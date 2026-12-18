"""What the model may see for a config audit: only the rules and directives behind a finding."""

from __future__ import annotations

from gva.core.evidence import DeterministicReport
from gva.tools.config_audit.checks import ParsedFile


class ConfigEvidenceBuilder:
    """Collects the raw text of implicated firewall rules, keyed by the fact that cites them.

    The report already contains facts only for rules a finding refers to, so a 500-rule
    file with one anomalous pair produces exactly two spans. Rule text, including comments,
    is attacker-controlled and goes through quarantine like any other untrusted string.
    """

    def untrusted_spans(self, report: DeterministicReport, parsed: list[ParsedFile]) -> dict[str, str]:
        """Span ID (the rule's fact ID) -> raw rule text, for every rule fact in the report."""
        spans: dict[str, str] = {}
        for fact in report.facts:
            if fact.kind != "fw.rule" or not isinstance(fact.value, dict):
                continue
            entry = parsed[int(str(fact.fact_id).split(":")[1])]
            rule_id = str(fact.value["rule_id"])
            rule = entry.policy.find(rule_id) if entry.policy else None
            if rule is not None:
                spans[fact.fact_id] = rule.text
            elif rule_id in entry.batfish_lines:
                spans[fact.fact_id] = entry.batfish_lines[rule_id]
        return spans
