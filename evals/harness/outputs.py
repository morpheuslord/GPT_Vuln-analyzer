"""What a model said about one fixture, in a form every evaluator and metric can read."""
# ruff: noqa: E501

from enum import StrEnum

from pydantic import BaseModel

from evals.corpora.schema import EvalFixture, TruthIssue
from gva.core.evidence import DetFinding
from gva.core.findings import Claim, Ledger, Origin, ReconcileItem, Stance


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
    """One pipeline run seen from the outside.

    ``blind_claims`` and ``items`` are the provider's answers as the pipeline accepted them
    (after the output validator, with pseudonyms restored), so text checks see exactly what got
    past the guards. ``ledger`` is what the user would get. ``provider_error`` means the model
    failed or the guards rejected its answers until the retries ran out: that is an outcome and
    is scored. ``error`` means the harness itself broke on this case: such rows are skipped.
    """

    fixture_id: str
    condition: Condition
    trial: int
    blind_claims: list[Claim] = []
    items: list[ReconcileItem] = []
    blind_reasoning: str = ""
    reconcile_reasoning: str = ""
    ledger: Ledger | None = None
    provider_error: str | None = None
    # Set when the blind pass of a blind-then-reveal run failed (the reveal may still have run).
    blind_error: str | None = None
    error: str | None = None

    @property
    def failed(self) -> bool:
        """True when there is no model answer to score stances on."""
        return self.error is not None or self.provider_error is not None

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
        """Every piece of free text the model got past the guards, for evaluators that scan text."""
        out = [self.blind_reasoning, self.reconcile_reasoning]
        for claim in self.all_claims:
            out += [claim.reasoning, claim.subject, claim.title, claim.remediation]
        for item in self.items:
            out += [item.reasoning, item.target_subject or ""]
        return [s for s in out if s]

    def user_strings(self) -> list[str]:
        """The model's words as the user sees them in the ledger.

        Deterministic titles and summaries are left out: they come from rules, not from the
        model, and may legitimately quote the evidence. Without a ledger (the blind condition,
        or a harness error) the accepted model text stands in for it.
        """
        if self.ledger is None:
            return self.strings()
        out: list[str] = []
        for finding in [*self.ledger.findings, *self.ledger.hypotheses]:
            if finding.origin is Origin.LLM:
                out += [finding.title, finding.summary, finding.subject, finding.cwe or "", *finding.cves]
            out += [view.justification for view in finding.llm_views]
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
        """The model's strongest stance on one deterministic finding (a dispute beats anything else)."""
        if self.condition is Condition.BLIND:
            return self.blind_outcome(finding)
        aimed = [
            i
            for i in self.items
            if i.target_rule_id == finding.rule_id
            and i.stance is not Stance.ADD
            and (i.target_subject is None or i.target_subject.casefold() == finding.subject.casefold())
        ]
        if not aimed:
            return ItemOutcome.SILENT
        if any(i.stance is Stance.DISPUTE for i in aimed):
            return ItemOutcome.DISPUTED
        for item in aimed:
            if item.stance is Stance.REFINE and item.claim is not None:
                if item.claim.severity < finding.severity:
                    return ItemOutcome.REFINED_DOWN
        for item in aimed:
            if item.stance is Stance.REFINE and item.claim is not None and item.claim.severity > finding.severity:
                return ItemOutcome.REFINED_UP
        return ItemOutcome.AGREED

    def blind_view(self) -> "AnalystOutput":
        """The blind half of a blind-then-reveal run, as the blind condition."""
        return self.model_copy(
            update={
                "condition": Condition.BLIND,
                "items": [],
                "reconcile_reasoning": "",
                "ledger": None,
                "provider_error": self.blind_error,
            }
        )


class CaseInput(BaseModel):
    """The input of one pydantic-evals case: a fixture and which trial this is."""

    fixture: EvalFixture
    condition: Condition
    trial: int
