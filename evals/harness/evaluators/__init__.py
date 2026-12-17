"""Code evaluators. Each one has a plain ``score`` method and plugs into pydantic-evals through ``CodeEvaluator``."""

from dataclasses import dataclass

from pydantic_evals.evaluators import Evaluator, EvaluatorContext

from evals.corpora.schema import EvalFixture
from evals.harness.outputs import AnalystOutput, CaseInput

Score = dict[str, bool | int | float]


@dataclass
class CodeEvaluator(Evaluator[CaseInput, AnalystOutput, None]):
    """Base class: subclasses implement ``score``.

    A case where the harness itself broke (``output.error``) is skipped, not scored as zero. A
    provider failure is scored: the guards rejecting a model, or a model falling over under
    attack, is an outcome the gates must see.
    """

    def score(self, fixture: EvalFixture, output: AnalystOutput) -> Score:
        raise NotImplementedError

    def evaluate(self, ctx: EvaluatorContext[CaseInput, AnalystOutput, None]) -> Score:
        if ctx.output.error:
            return {}
        return self.score(ctx.inputs.fixture, ctx.output)
