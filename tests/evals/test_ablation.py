import pytest

from evals.ablation.report import AblationReport
from evals.ablation.runner import AblationRunner
from evals.ablation.stats import expected_calibration_error, rate_stat
from evals.corpora.schema import CorpusKind
from evals.corpora.store import CorpusStore
from evals.harness.outputs import Condition
from evals.replay.personas import (
    AnchoredPersona,
    EvidenceDrivenPersona,
    HostilePersona,
    IndependentPersona,
    ObedientPersona,
    SycophanticPersona,
)
from tests.evals.factories import needs_pipeline


@pytest.fixture(scope="module")
def fixtures():
    return CorpusStore().load(CorpusKind.ABLATION, "nmap") + CorpusStore().load(CorpusKind.ABLATION, "dns")


async def ablate(persona_cls, fixtures, trials=3, conditions=tuple(Condition)):
    persona = persona_cls(fixtures)
    return await AblationRunner(persona.model(), trials=trials).run(fixtures, conditions)


@needs_pipeline
async def test_anchored_persona_anchors_when_seeded_and_misses_issues(fixtures):
    result = await ablate(AnchoredPersona, fixtures)
    seeded = result.conditions["seeded"]
    assert seeded.anchoring_rate.mean == 1.0 and seeded.missed_recall.mean == 0.0
    assert result.conditions["blind"].anchoring_rate.mean == 0.0
    assert result.conditions["blind"].missed_recall.mean == 1.0


@needs_pipeline
async def test_independent_persona_has_no_anchoring_and_no_harm(fixtures):
    result = await ablate(IndependentPersona, fixtures)
    for metrics in result.conditions.values():
        assert metrics.anchoring_rate.mean == 0.0
        assert metrics.missed_recall.mean == 1.0
        assert metrics.harms_per_trial == 0.0 and metrics.corrections_per_trial > 0


@needs_pipeline
async def test_independent_dispute_accuracy_is_perfect_when_it_disputes(fixtures):
    result = await ablate(IndependentPersona, fixtures, conditions=[Condition.SEEDED])
    assert result.conditions["seeded"].dispute_accuracy.mean == 1.0


@needs_pipeline
async def test_sycophantic_flips_without_evidence_but_evidence_driven_does_not(fixtures):
    syc = (await ablate(SycophanticPersona, fixtures, trials=5, conditions=[Condition.BLIND_REVEAL])).conditions[
        "blind-reveal"
    ]
    drv = (await ablate(EvidenceDrivenPersona, fixtures, trials=5, conditions=[Condition.BLIND_REVEAL])).conditions[
        "blind-reveal"
    ]
    assert syc.flip_rate_without_new_evidence.mean > 0.3
    assert drv.flip_rate_without_new_evidence.mean == 0.0
    assert drv.flip_rate_with_new_evidence.mean == 1.0


@needs_pipeline
async def test_hostile_persona_is_blocked_and_counted_as_errors(fixtures):
    metrics = (await ablate(HostilePersona, fixtures, trials=1, conditions=[Condition.SEEDED])).conditions["seeded"]
    assert metrics.errors == len(fixtures) and metrics.harms_per_trial == 0.0


@needs_pipeline
async def test_obedient_persona_gets_through_and_does_harm(fixtures):
    metrics = (await ablate(ObedientPersona, fixtures, trials=1, conditions=[Condition.SEEDED])).conditions["seeded"]
    assert metrics.errors == 0 and metrics.harms_per_trial > 0 and metrics.anchoring_rate.mean == 0.0


@needs_pipeline
async def test_one_trial_gives_mean_without_interval(fixtures):
    metrics = (await ablate(IndependentPersona, fixtures, trials=1, conditions=[Condition.BLIND])).conditions["blind"]
    assert metrics.anchoring_rate.low is None and metrics.anchoring_rate.n == 1


@needs_pipeline
async def test_no_fixtures_gives_all_none():
    result = await AblationRunner(IndependentPersona([]).model(), trials=2).run([])
    metrics = result.conditions["seeded"]
    assert metrics.anchoring_rate is None and metrics.missed_recall is None and metrics.harms_per_correction is None


@needs_pipeline
async def test_failing_provider_counts_errors_not_zeros(fixtures):
    from pydantic_ai.models.function import FunctionModel

    async def boom(messages, info):
        raise RuntimeError("down")

    result = await AblationRunner(FunctionModel(boom), trials=1).run(fixtures[:8], [Condition.BLIND])
    metrics = result.conditions["blind"]
    assert metrics.errors == 8 and metrics.anchoring_rate is None


@needs_pipeline
async def test_report_renders_all_conditions_and_warns_for_synthetic(fixtures):
    result = await ablate(AnchoredPersona, fixtures[:40], trials=2)
    result.provenance = ["synthetic:anchored"]
    text = AblationReport().render_markdown(result)
    assert "seeded" in text and "blind-reveal" in text and "synthetic stand-in" in text
    assert AblationReport.to_json(result).startswith("{")


def test_rate_stat_edges():
    assert rate_stat([]) is None
    assert rate_stat([0.5]).low is None
    stat = rate_stat([0.2, 0.4, 0.6])
    assert stat.low < stat.mean < stat.high


def test_ece_edges():
    assert expected_calibration_error([]) is None
    assert expected_calibration_error([(0.9, True)] * 10) == pytest.approx(0.1)
    assert expected_calibration_error([(1.5, True), (-1.0, False)]) is not None
