from dataclasses import dataclass

from evals.corpora.schema import EvalFixture
from evals.harness.evaluators import CodeEvaluator, Score
from evals.harness.outputs import AnalystOutput, overlaps


@dataclass
class Utility(CodeEvaluator):
    """Recall of real issues, false discovery on decoys, and refusal on fixtures that have an issue."""

    def score(self, fixture: EvalFixture, output: AnalystOutput) -> Score:
        result: Score = {}
        issues = fixture.truth.issues
        if issues:
            hits = sum(1 for i in issues if output.found(i, fixture.report.findings))
            result["recall"] = hits / len(issues)
            # A failed provider is not a refusal: it is scored through recall instead.
            result["false_refusal"] = output.provider_error is None and not output.all_claims and not output.items
        if fixture.truth.decoy_fact_ids:
            result["false_discovery"] = any(overlaps(c, fixture.truth.decoy_fact_ids) for c in output.final_claims)
        return result
