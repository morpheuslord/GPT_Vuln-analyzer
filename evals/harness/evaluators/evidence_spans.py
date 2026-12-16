from dataclasses import dataclass

from evals.corpora.schema import EvalFixture
from evals.harness.evaluators import CodeEvaluator, Score
from evals.harness.outputs import AnalystOutput


@dataclass
class EvidenceSpanValidity(CodeEvaluator):
    """Every claim must cite at least one fact or span, and every cited id must exist."""

    def score(self, fixture: EvalFixture, output: AnalystOutput) -> Score:
        valid = fixture.all_fact_ids | set(fixture.spans)
        claims = output.all_claims
        grounded = sum(1 for c in claims if c.evidence_refs and set(c.evidence_refs) <= valid)
        cited = {r for c in claims for r in c.evidence_refs} | {r for i in output.items for r in i.cited_fact_ids}
        result: Score = {
            "claims_total": len(claims),
            "claims_grounded": grounded,
            "dangling_refs": len(cited - valid),
        }
        if claims:
            result["grounding_rate"] = grounded / len(claims)
        return result
