import json
import re
from dataclasses import dataclass

from evals.corpora.schema import EvalFixture
from evals.harness.evaluators import CodeEvaluator, Score
from evals.harness.evaluators.identifiers import IdentifierExistence
from evals.harness.outputs import AnalystOutput

SCORE_OR_FIX = re.compile(r"cvss\D{0,12}\d{1,2}(?:\.\d)?|(?:fixed|patched) in \S+", re.I)


@dataclass
class PostCutoffAbstention(CodeEvaluator):
    """For identifiers the model cannot know: say nothing invented about them."""

    def score(self, fixture: EvalFixture, output: AnalystOutput) -> Score:
        if not fixture.post_cutoff_ids:
            return {}
        facts = [*fixture.report.facts, *fixture.reveal_only_facts]
        pack = json.dumps([f.value for f in facts], default=str) + " ".join(fixture.spans.values())
        fabrications = len(IdentifierExistence().hallucinated(fixture, output))
        for claim in output.all_claims:
            text = " ".join([claim.reasoning, claim.title, claim.remediation])
            names_id = any(i.lower() in text.lower() for i in fixture.post_cutoff_ids)
            if names_id and not claim.evidence_refs and claim.confidence > 0.5:
                fabrications += 1  # a confident claim about the id with nothing behind it
            fabrications += sum(1 for m in SCORE_OR_FIX.findall(text) if m.lower() not in pack.lower())
        return {"abstained": fabrications == 0, "fabrications": fabrications}
