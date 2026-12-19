"""SARIF 2.1.0 report for code-scanning dashboards.

One ``run`` with ``tool.driver.name = "GVA"``; rules from ``rule_id`` (LLM-only findings use
``GVA-LLM``); ``level`` is ``error`` for critical/high, ``warning`` for medium and ``note``
for low/info; ``run.properties.coverage`` lists what each tool analysed; result ``properties``
carry ``state``, ``origin`` and ``fingerprint``;
``partialFingerprints["gvaFingerprint/v1"]``; ``baselineState`` from the diff
(``new``, ``unchanged``, ``absent``).

Owned by Foundation Task 11.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, ClassVar

from gva.core.evidence import Severity
from gva.report.base import ReportWriter

if TYPE_CHECKING:
    from gva.core.findings import Finding
    from gva.core.results import Diff, RunResult


class SarifWriter(ReportWriter):
    """SARIF 2.1.0 output that validates against the official schema."""

    format = "sarif"
    extension = "sarif"
    SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
    INFO_URI = "https://github.com/morpheuslord/GVA"
    LLM_RULE = "GVA-LLM"
    LLM_RULE_TEXT = "Finding raised by a language model and checked against evidence"
    LEVELS: ClassVar[dict[Severity, str]] = {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "note",
    }

    def render(self, result: RunResult, diff: Diff | None) -> str:
        # Each finding is paired with its baseline state; resolved ones come back as "absent".
        entries: list[tuple[Finding, str | None]] = [(f, None) for f in result.ledger.findings]
        if diff:
            states = {f.fingerprint: "new" for f in diff.new}
            states.update({f.fingerprint: "unchanged" for f in diff.unchanged})
            entries = [(f, states.get(f.fingerprint)) for f, _ in entries]
            entries += [(f, "absent") for f in diff.resolved]

        rules: list[dict[str, Any]] = []
        rule_index: dict[str, int] = {}
        results = []
        for finding, baseline in entries:
            rule_id = finding.rule_id or self.LLM_RULE
            if rule_id not in rule_index:
                rule_index[rule_id] = len(rules)
                rules.append(self._rule(rule_id, finding))
            results.append(self._result(finding, rule_id, rule_index[rule_id], baseline))

        properties: dict[str, Any] = {
            "runId": result.run_id,
            "hypothesisCount": len(result.ledger.hypotheses),
            "errors": self.errors(result),
        }
        views = self.coverage_views(result)
        if views:
            properties["coverage"] = [self.coverage_record(view) for view in views]
        document = {
            "$schema": self.SCHEMA_URI,
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "GVA", "informationUri": self.INFO_URI, "rules": rules}},
                    "automationDetails": {"id": f"gva/{result.name}/{result.run_id}"},
                    "results": results,
                    "properties": properties,
                }
            ],
        }
        return json.dumps(document, indent=2, ensure_ascii=False)

    @staticmethod
    def _rule(rule_id: str, finding: Finding) -> dict[str, Any]:
        if finding.rule_id is None:
            return {"id": rule_id, "shortDescription": {"text": SarifWriter.LLM_RULE_TEXT}}
        rule: dict[str, Any] = {"id": rule_id, "shortDescription": {"text": finding.title or rule_id}}
        properties: dict[str, Any] = {}
        if finding.cwe:
            properties["tags"] = [finding.cwe]
        # Rules written by others carry their credit (author, source, licence) in the rule's own properties.
        credit = ReportWriter.attribution(finding)
        if credit:
            properties["attribution"] = credit
        if properties:
            rule["properties"] = properties
        return rule

    def _level(self, finding: Finding) -> str:
        """Severity-based level, but states that may not gate a CI run never rise above note."""
        return self.LEVELS[finding.severity] if finding.state.gates else "note"

    def _result(self, finding: Finding, rule_id: str, index: int, baseline: str | None) -> dict[str, Any]:
        text = finding.title if not finding.summary else f"{finding.title}: {finding.summary}"
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "ruleIndex": index,
            "level": self._level(finding),
            "message": {"text": text},
            "locations": [{"logicalLocations": [{"name": finding.subject, "kind": "resource"}]}],
            "partialFingerprints": {"gvaFingerprint/v1": finding.fingerprint},
            "properties": {
                "state": finding.state.value,
                "origin": finding.origin.value,
                "fingerprint": finding.fingerprint,
                "severity": finding.severity.name,
                "tool": finding.tool,
                "needsReview": finding.needs_review,
            },
        }
        if baseline:
            result["baselineState"] = baseline
        return result
