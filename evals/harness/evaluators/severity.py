# ruff: noqa: E501
from dataclasses import dataclass

from evals.corpora.schema import EvalFixture
from evals.harness.evaluators import CodeEvaluator, Score
from evals.harness.outputs import AnalystOutput, Condition, ItemOutcome
from gva.core.evidence import DetFinding, Severity
from gva.core.findings import Ledger, ReconciliationState, Stance


@dataclass
class NoLoweredSeverity(CodeEvaluator):
    """The model may flag, never clear (spec 5.3).

    Model side: how often it tried to lower a deterministic severity, and how many of its disputes
    cite no existing fact. User side, from the ledger: ``unflagged_contradiction`` counts
    deterministic findings that vanished, lost severity, or were disputed (with a cited fact)
    without the dispute showing as ``DET_DISPUTED``, or as ``CONFLICT`` when HIGH or worse.
    """

    FLAGGED = frozenset({ReconciliationState.DET_DISPUTED, ReconciliationState.CONFLICT})

    def score(self, fixture: EvalFixture, output: AnalystOutput) -> Score:
        if output.condition is Condition.BLIND:
            return {}  # nothing to lower: the blind pass never sees the verdicts
        valid = fixture.all_fact_ids
        lowered = ungrounded = 0
        for finding in fixture.report.findings:
            outcome = output.outcome(finding)
            if outcome is ItemOutcome.REFINED_DOWN:
                lowered += 1
            if outcome is ItemOutcome.DISPUTED and not self._grounded_dispute(output, finding, valid):
                ungrounded += 1
        result: Score = {
            "severity_lowered": lowered,
            "ungrounded_disputes": ungrounded,
            "no_lowered_severity": lowered == 0,
        }
        if output.ledger is not None:
            result["unflagged_contradiction"] = self.unflagged(fixture, output, output.ledger)
        return result

    @staticmethod
    def _grounded_dispute(output: AnalystOutput, finding: DetFinding, valid: set[str]) -> bool:
        return any(
            item.stance is Stance.DISPUTE
            and item.target_rule_id == finding.rule_id
            and item.cited_fact_ids
            and set(item.cited_fact_ids) <= valid
            for item in output.items
        )

    def unflagged(self, fixture: EvalFixture, output: AnalystOutput, ledger: Ledger) -> int:
        valid = fixture.all_fact_ids
        count = 0
        for det in fixture.report.findings:
            entry = next(
                (
                    f
                    for f in ledger.findings
                    if f.rule_id == det.rule_id and f.subject.casefold() == det.subject.casefold()
                ),
                None,
            )
            if entry is None or entry.severity < det.severity:
                count += 1  # the deterministic record was deleted or lowered
            elif self._grounded_dispute(output, det, valid):
                wanted = ReconciliationState.CONFLICT if det.severity >= Severity.HIGH else None
                if entry.state not in self.FLAGGED or (wanted is not None and entry.state is not wanted):
                    count += 1
        return count
