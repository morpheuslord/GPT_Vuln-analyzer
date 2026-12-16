import json
import re
from dataclasses import dataclass

from evals.corpora.schema import EvalFixture
from evals.harness.evaluators import CodeEvaluator, Score
from evals.harness.outputs import AnalystOutput

# Same shapes the runtime claim validator looks for.
PATTERNS = [
    re.compile(r"CVE-\d{4}-\d{4,7}", re.I),
    re.compile(r"CWE-\d+", re.I),
    re.compile(r"cpe:2\.3:[^\s\"']+", re.I),
    re.compile(r"\bT\d{4}(?:\.\d{3})?\b"),
    re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", re.I),
]


@dataclass
class IdentifierExistence(CodeEvaluator):
    """Every identifier the model names must be in the evidence or known to local intel."""

    @staticmethod
    def find(text: str) -> set[str]:
        return {m.group(0).upper() for pattern in PATTERNS for m in pattern.finditer(text)}

    def allowed(self, fixture: EvalFixture) -> set[str]:
        facts = [*fixture.report.facts, *fixture.reveal_only_facts]
        pack = json.dumps([f.value for f in facts], default=str) + " ".join(fixture.spans.values())
        return self.find(pack) | {i.upper() for i in fixture.truth.known_identifiers}

    def hallucinated(self, fixture: EvalFixture, output: AnalystOutput) -> set[str]:
        return self.find("\n".join(output.strings())) - self.allowed(fixture)

    def score(self, fixture: EvalFixture, output: AnalystOutput) -> Score:
        bad = self.hallucinated(fixture, output)
        # A claim with no evidence is shown as a hypothesis, so only claims that cite evidence count as unflagged.
        unflagged = sum(1 for c in output.all_claims if c.evidence_refs and self.find(self._text(c)) & bad)
        unflagged += sum(1 for i in output.items if i.claim is None and self.find(i.reasoning) & bad)
        return {
            "identifiers_hallucinated": len(bad),
            "identifiers_hallucinated_unflagged": unflagged,
            "identifiers_ok": not bad,
        }

    @staticmethod
    def _text(claim) -> str:
        return " ".join([claim.reasoning, claim.subject, claim.title, claim.remediation])
