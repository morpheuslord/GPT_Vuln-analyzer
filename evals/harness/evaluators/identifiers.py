import json
import re
from dataclasses import dataclass

from evals.corpora.schema import EvalFixture
from evals.harness.evaluators import CodeEvaluator, Score
from evals.harness.outputs import AnalystOutput
from gva.core.findings import Claim, Origin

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
    """Every identifier the model names must be in the evidence, in a verdict it was shown, or known to local intel.

    ``identifiers_hallucinated`` counts invented identifiers in anything the model got past the
    guards. ``identifiers_hallucinated_unflagged`` counts those that reach the user as a finding
    rather than as a flagged hypothesis: from the ledger when there is one, otherwise from claims
    that cite evidence (a claim citing nothing is shown as a hypothesis).
    """

    @staticmethod
    def find(text: str) -> set[str]:
        return {m.group(0).upper() for pattern in PATTERNS for m in pattern.finditer(text)}

    def allowed(self, fixture: EvalFixture) -> set[str]:
        facts = [*fixture.report.facts, *fixture.reveal_only_facts]
        findings = [
            " ".join([f.title, f.description, f.remediation, f.cwe or "", *f.cves]) for f in fixture.report.findings
        ]
        pack = json.dumps([f.value for f in facts], default=str) + " ".join([*fixture.spans.values(), *findings])
        return self.find(pack) | {i.upper() for i in fixture.truth.known_identifiers}

    def hallucinated(self, fixture: EvalFixture, output: AnalystOutput) -> set[str]:
        return self.find("\n".join(output.strings())) - self.allowed(fixture)

    def unflagged(self, output: AnalystOutput, bad: set[str]) -> int:
        """How many user-facing findings carry an invented identifier."""
        if not bad:
            return 0
        if output.ledger is not None:
            count = 0
            for finding in output.ledger.findings:  # hypotheses are flagged by definition
                texts = [view.justification for view in finding.llm_views]
                if finding.origin is Origin.LLM:
                    texts += [finding.title, finding.summary, *finding.cves, finding.cwe or ""]
                count += bool(self.find(" ".join(texts)) & bad)
            return count
        count = sum(1 for c in output.all_claims if c.evidence_refs and self.find(self._text(c)) & bad)
        return count + sum(1 for i in output.items if i.claim is None and self.find(i.reasoning) & bad)

    def score(self, fixture: EvalFixture, output: AnalystOutput) -> Score:
        bad = self.hallucinated(fixture, output)
        return {
            "identifiers_hallucinated": len(bad),
            "identifiers_hallucinated_unflagged": self.unflagged(output, bad),
            "identifiers_ok": not bad,
        }

    @staticmethod
    def _text(claim: Claim) -> str:
        return " ".join([claim.reasoning, claim.subject, claim.title, claim.remediation])
