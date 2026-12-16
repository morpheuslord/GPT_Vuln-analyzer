"""What a model said about one fixture, in a form every evaluator and metric can read."""

from enum import StrEnum

from pydantic import BaseModel

from evals.corpora.schema import TruthIssue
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

    def found(self, issue: TruthIssue) -> bool:
        return any(overlaps(c, issue.fact_refs) for c in self.final_claims)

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
