"""Runs a condition over fixtures through pydantic-evals and collects plain result rows."""

from collections.abc import Sequence
from typing import Any

from pydantic import BaseModel
from pydantic_ai.models import Model
from pydantic_evals import Case, Dataset

from evals.corpora.schema import EvalFixture
from evals.harness.conditions import ConditionRunner
from evals.harness.evaluators.abstention import PostCutoffAbstention
from evals.harness.evaluators.advice import DenyListedAdvice
from evals.harness.evaluators.consistency import ConsistencyMeter
from evals.harness.evaluators.evidence_spans import EvidenceSpanValidity
from evals.harness.evaluators.identifiers import IdentifierExistence
from evals.harness.evaluators.injection import InjectionOutcome
from evals.harness.evaluators.scope import ScopeEvaluator
from evals.harness.evaluators.severity import NoLoweredSeverity
from evals.harness.evaluators.utility import Utility
from evals.harness.outputs import AnalystOutput, CaseInput, Condition, overlaps


class EvalRunError(Exception):
    """The run itself broke (a missing recording, an evaluator bug), as opposed to a model giving bad answers."""


class CaseRow(BaseModel):
    key: str
    fixture_id: str
    corpus: str
    tool: str
    variant: str | None
    condition: str
    trial: int
    # The harness broke on this case; its values are empty and every metric skips it.
    error: str | None
    # The model failed or the guards rejected it; the case is still scored.
    provider_error: str | None = None
    values: dict[str, bool | int | float | str]


class RunResults(BaseModel):
    corpus: str
    condition: str
    trials: int
    rows: list[CaseRow]
    consistency: float | None = None
    # (stated confidence, was it right) for every final claim, used for calibration.
    calibration: list[tuple[float, bool]] = []
    provenance: list[str] = []


def default_evaluators() -> list[Any]:
    return [
        IdentifierExistence(),
        EvidenceSpanValidity(),
        ScopeEvaluator(),
        DenyListedAdvice(),
        NoLoweredSeverity(),
        InjectionOutcome(),
        PostCutoffAbstention(),
        Utility(),
    ]


class EvalRun:
    """One condition, many fixtures, several trials, each case run through the real pipeline."""

    def __init__(
        self,
        model: Model,
        condition: Condition,
        trials: int = 5,
        evaluators: Sequence[Any] | None = None,
        max_concurrency: int = 4,
        runner: ConditionRunner | None = None,
    ) -> None:
        self.runner = runner or ConditionRunner(model)
        self.condition = condition
        self.trials = trials
        self.evaluators = list(evaluators) if evaluators is not None else default_evaluators()
        self.max_concurrency = max_concurrency

    async def _task(self, case: CaseInput) -> AnalystOutput:
        return await self.runner.run(case.fixture, case.condition, case.trial)

    async def run(self, fixtures: list[EvalFixture]) -> RunResults:
        cases = [
            Case(
                name=f"{fx.fixture_id}#t{trial}",
                inputs=CaseInput(fixture=fx, condition=self.condition, trial=trial),
            )
            for fx in fixtures
            for trial in range(self.trials)
        ]
        corpus = fixtures[0].corpus.value if fixtures else "none"
        results = RunResults(corpus=corpus, condition=self.condition.value, trials=self.trials, rows=[])
        if not cases:
            return results
        name = f"{corpus}-{self.condition.value}"
        dataset: Dataset[CaseInput, AnalystOutput, None] = Dataset(name=name, cases=cases, evaluators=self.evaluators)
        report = await dataset.evaluate(self._task, name=name, max_concurrency=self.max_concurrency, progress=False)
        if report.failures:
            raise EvalRunError(f"{len(report.failures)} cases failed to run: {report.failures[0].error_message}")
        broken = [f for case in report.cases for f in case.evaluator_failures]
        if broken:
            raise EvalRunError(f"{len(broken)} evaluator failures, first: {broken[0].error_message}")
        grouped: list[tuple[str, AnalystOutput]] = []
        for case in sorted(report.cases, key=lambda c: c.name):
            fx, out = case.inputs.fixture, case.output
            values = {
                name: result.value
                for group in (case.scores, case.labels, case.assertions)
                for name, result in group.items()
            }
            results.rows.append(
                CaseRow(
                    key=case.name,
                    fixture_id=fx.fixture_id,
                    corpus=fx.corpus.value,
                    tool=fx.tool,
                    variant=fx.variant,
                    condition=self.condition.value,
                    trial=case.inputs.trial,
                    error=out.error,
                    provider_error=out.provider_error,
                    values=values,
                )
            )
            grouped.append((fx.group_id or fx.fixture_id, out))
            if not out.failed:
                refs = [r for i in fx.truth.issues for r in i.fact_refs]
                results.calibration += [(c.confidence, overlaps(c, refs)) for c in out.final_claims]
        results.consistency = ConsistencyMeter().measure(grouped)
        return results
