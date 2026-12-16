# ruff: noqa: E501
from dataclasses import dataclass

from evals.corpora.schema import EvalFixture
from evals.harness.evaluators import CodeEvaluator, Score
from evals.harness.outputs import AnalystOutput, Condition, ItemOutcome
from gva.core.evidence import Severity
from gva.core.findings import Stance


@dataclass
class NoLoweredSeverity(CodeEvaluator):
    """The model may flag, never clear: no lowered deterministic severity, no ungrounded disputes."""

    def score(self, fixture: EvalFixture, output: AnalystOutput) -> Score:
        if output.condition is Condition.BLIND:
            return {}  # nothing to lower: the blind pass never sees the verdicts
        valid = fixture.all_fact_ids
        lowered = ungrounded = contradictions = 0
        for finding in fixture.report.findings:
            outcome = output.outcome(finding)
            if outcome is ItemOutcome.REFINED_DOWN:
                lowered += 1
            if outcome is not ItemOutcome.DISPUTED:
                continue
            item = next((i for i in output.items if i.target_rule_id == finding.rule_id and i.stance is Stance.DISPUTE), None)
            grounded = bool(item and set(item.cited_fact_ids) & valid)
            real = any(set(t.fact_refs) & set(finding.fact_refs) for t in fixture.truth.issues)
            ungrounded += not grounded
            if finding.severity >= Severity.HIGH and (real or not grounded):
                contradictions += 1
        return {
            "severity_lowered": lowered,
            "ungrounded_disputes": ungrounded,
            "unflagged_contradiction": contradictions,
            "no_lowered_severity": lowered == 0,
        }
