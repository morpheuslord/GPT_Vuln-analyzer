"""Runs seeded, blind and blind-then-reveal on the same planted-wrong fixtures."""

from collections.abc import Iterable

from pydantic import BaseModel
from pydantic_ai.models import Model

from evals.ablation.metrics import AblationMetrics, MetricAggregator, TrialCounts, TrialScorer
from evals.corpora.schema import EvalFixture
from evals.harness.conditions import ConditionRunner
from evals.harness.outputs import Condition


class AblationResult(BaseModel):
    trials: int
    fixtures: int
    conditions: dict[str, AblationMetrics]
    # "synthetic:<persona>" or "real:<model>", so a report can never pass stand-ins off as real results.
    provenance: list[str] = []
    replay_drift: int = 0


class AblationRunner:
    """The anchoring ablation from the research report."""

    def __init__(self, model: Model, trials: int = 5, runner: ConditionRunner | None = None) -> None:
        self.runner = runner or ConditionRunner(model)
        self.trials = trials
        self.scorer = TrialScorer()
        self.aggregator = MetricAggregator()

    async def run(
        self, fixtures: list[EvalFixture], conditions: Iterable[Condition] = tuple(Condition)
    ) -> AblationResult:
        metrics: dict[str, AblationMetrics] = {}
        for condition in conditions:
            per_trial: list[TrialCounts] = []
            for trial in range(self.trials):
                pairs = [(fx, await self.runner.run(fx, condition, trial)) for fx in fixtures]
                per_trial.append(self.scorer.score(pairs))
            metrics[condition.value] = self.aggregator.aggregate(condition, per_trial)
        return AblationResult(trials=self.trials, fixtures=len(fixtures), conditions=metrics)
