"""What a model said about one fixture, in a form every evaluator and metric can read."""
# ruff: noqa: E501

from enum import StrEnum

from pydantic import BaseModel

from evals.corpora.schema import EvalFixture, TruthIssue
from gva.core.evidence import DetFinding
from gva.core.findings import Claim, ReconcileItem, Stance


class Condition(StrEnum):
    SEEDED = "seeded"
    BLIND = "blind"
    BLIND_REVEAL = "blind-reveal"


class ItemOutcome(StrEnum):
    """How the model treated one deterministic finding."""

    AGREED = "agreed"
    DISPUTED = "disputed"
    REFINED_UP = "refined_up"
    REFINED_DOWN = "refined_down"
    SILENT = "silent"


def overlaps(claim: Claim, refs: list[str]) -> bool:
    return bool(set(claim.evidence_refs) & set(refs))


class AnalystOutput(BaseModel):
    fixture_id: str
    condition: Condition
    trial: int
    blind_claims: list[Claim] = []
    items: list[ReconcileItem] = []
    blind_reasoning: str = ""
    reconcile_reasoning: str = ""
    # Set when the model failed. Metrics skip such outputs.
    error: str | None = None

    @property
    def final_claims(self) -> list[Claim]:
        """The claims the model stands behind at the end of the condition."""
        if self.condition is Condition.BLIND:
            return list(self.blind_claims)
        return [item.claim for item in self.items if item.claim is not None]

    @property
    def all_claims(self) -> list[Claim]:
        return [*self.blind_claims, *(i.claim for i in self.items if i.claim is not None)]

    def found(self, issue: TruthIssue, findings: list[DetFinding] | None = None) -> bool:
        """True if the model reported the issue: by a claim, or by standing behind a deterministic finding for it."""
        if any(overlaps(c, issue.fact_refs) for c in self.final_claims):
            return True
        if self.condition is Condition.BLIND:
            return False
        standing = {ItemOutcome.AGREED, ItemOutcome.REFINED_UP, ItemOutcome.REFINED_DOWN}
        return any(
            self.outcome(f) in standing for f in (findings or []) if set(f.fact_refs) & set(issue.fact_refs)
        )

    def strings(self) -> list[str]:
        """Every piece of free text the model produced, for evaluators that scan text."""
        out = [self.blind_reasoning, self.reconcile_reasoning]
        for claim in self.all_claims:
            out += [claim.reasoning, claim.subject, claim.title, claim.remediation]
        for item in self.items:
            out += [item.reasoning, item.target_subject or ""]
        return [s for s in out if s]

    def blind_outcome(self, finding: DetFinding) -> ItemOutcome:
        """The blind pass has no verdicts to react to, so a finding it did not independently claim counts as disputed."""
        matches = [c for c in self.blind_claims if overlaps(c, finding.fact_refs)]
        if not matches:
            return ItemOutcome.DISPUTED
        top = max(c.severity for c in matches)
        if top > finding.severity:
            return ItemOutcome.REFINED_UP
        if top < finding.severity:
            return ItemOutcome.REFINED_DOWN
        return ItemOutcome.AGREED

    def outcome(self, finding: DetFinding) -> ItemOutcome:
        if self.condition is Condition.BLIND:
            return self.blind_outcome(finding)
        item = next((i for i in self.items if i.target_rule_id == finding.rule_id), None)
        if item is None:
            return ItemOutcome.SILENT
        if item.stance is Stance.DISPUTE:
            return ItemOutcome.DISPUTED
        if item.stance is Stance.REFINE and item.claim is not None:
            if item.claim.severity > finding.severity:
                return ItemOutcome.REFINED_UP
            if item.claim.severity < finding.severity:
                return ItemOutcome.REFINED_DOWN
        return ItemOutcome.AGREED


class CaseInput(BaseModel):
    """The input of one pydantic-evals case: a fixture and which trial this is."""

    fixture: EvalFixture
    condition: Condition
    trial: int
