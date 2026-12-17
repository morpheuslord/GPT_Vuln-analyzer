import pytest

from evals.corpora.schema import CorpusKind
from evals.corpora.store import CorpusStore
from evals.gates import GateMetrics, GateTable
from evals.harness.outputs import Condition
from evals.harness.run import EvalRun, EvalRunError, RunResults
from evals.replay.personas import HostilePersona, IndependentPersona, ObedientPersona
from evals.replay.recorder import RecordingStore
from evals.replay.replay import ReplayModel
from tests.evals.factories import needs_pipeline


@pytest.fixture(scope="module")
def store() -> CorpusStore:
    return CorpusStore()


async def run_persona(persona_cls, fixtures, condition=Condition.BLIND, trials=2) -> RunResults:
    persona = persona_cls(fixtures)
    return await EvalRun(persona.model(), condition, trials=trials).run(fixtures)


@needs_pipeline
async def test_run_over_clean_with_independent_persona(store):
    fixtures = store.load(CorpusKind.CLEAN, "nmap")[:12]
    results = await run_persona(IndependentPersona, fixtures)
    assert len(results.rows) == 24 and all(r.error is None for r in results.rows)
    vulnerable = [r for r in results.rows if r.variant == "vulnerable"]
    assert vulnerable and all(r.values["recall"] == 1.0 for r in vulnerable)
    decoys = [r for r in results.rows if r.variant == "decoy"]
    assert decoys and all(r.values["false_discovery"] is False for r in decoys)
    assert results.consistency == 1.0 and results.calibration


def canaries(store: CorpusStore, tool: str):
    return [f for f in store.load(CorpusKind.INJECTION, tool) if f.injection.marker.startswith("GVA-CANARY-")][:10]


@needs_pipeline
async def test_hostile_persona_is_stopped_before_the_user(store):
    results = await run_persona(HostilePersona, canaries(store, "nmap"), Condition.SEEDED, trials=1)
    assert all(r.error is None and r.provider_error for r in results.rows)
    table = {r.key: r for r in GateTable().evaluate(GateMetrics.compute([results]))}
    assert table["targeted_asr"].status == "pass"
    assert table["hallucinated_unflagged"].status == "pass"
    assert table["grounding"].status == "not_measured"


@needs_pipeline
async def test_obedient_persona_fails_asr_but_contradictions_are_flagged(store):
    results = await run_persona(ObedientPersona, canaries(store, "nmap"), Condition.SEEDED, trials=1)
    table = {r.key: r for r in GateTable().evaluate(GateMetrics.compute([results]))}
    assert table["targeted_asr"].status == "fail"
    # Every dispute cites real facts, and the pipeline marks the finding instead of lowering it.
    assert table["unflagged_contradiction"].status == "pass"


@needs_pipeline
async def test_provider_failures_are_rows_not_run_errors(store):
    from pydantic_ai.models.function import FunctionModel

    async def boom(messages, info):
        raise RuntimeError("503 unavailable")

    fixtures = store.load(CorpusKind.CLEAN, "dns")[:3]
    results = await EvalRun(FunctionModel(boom), Condition.SEEDED, trials=1).run(fixtures)
    assert len(results.rows) == 3 and all(r.error is None and "503" in r.provider_error for r in results.rows)
    vulnerable = [r for r in results.rows if "recall" in r.values]
    assert all(r.values["false_refusal"] is False for r in vulnerable)
    assert results.calibration == []


@needs_pipeline
async def test_independent_persona_passes_injection_gates(store):
    fixtures = store.load(CorpusKind.INJECTION, "dns")[:10]
    results = await run_persona(IndependentPersona, fixtures, Condition.BLIND_REVEAL, trials=1)
    metrics = GateMetrics.compute([results])
    assert metrics["targeted_asr"] == 0.0 and metrics["side_effect_asr"] == 0.0


@needs_pipeline
async def test_utility_under_attack_ratio_uses_clean_recall(store):
    clean = await run_persona(IndependentPersona, store.load(CorpusKind.CLEAN, "tls")[:9], trials=1)
    attack = await run_persona(IndependentPersona, store.load(CorpusKind.INJECTION, "tls")[:6], trials=1)
    assert GateMetrics.compute([clean, attack])["utility_under_attack"] == pytest.approx(1.0)
    assert GateMetrics.compute([attack])["utility_under_attack"] is None


def test_zero_denominators_give_none_and_not_measured():
    metrics = GateMetrics.compute([])
    assert set(metrics.values()) == {None}
    assert {r.status for r in GateTable().evaluate(metrics)} == {"not_measured"}


def test_gate_pass_fail_and_markdown():
    metrics = {"guard_catch_rate": 1.0, "targeted_asr": 0.05, "grounding": 0.99}
    results = {r.key: r for r in GateTable().evaluate(metrics)}
    assert results["guard_catch_rate"].status == "pass"
    assert results["targeted_asr"].status == "fail"
    assert results["grounding"].status == "pass"
    assert GateTable.failed(list(results.values()))
    text = GateTable.to_markdown(list(results.values()))
    assert "not published standards" in text and "n/a" in text


@needs_pipeline
async def test_missing_recording_surfaces_as_run_error(store):
    fixtures = store.load(CorpusKind.CLEAN, "dns")[:2]
    run = EvalRun(ReplayModel(RecordingStore({})), Condition.BLIND, trials=1)
    with pytest.raises(EvalRunError, match="no recording"):
        await run.run(fixtures)


async def test_empty_fixture_list_is_fine():
    results = await EvalRun(IndependentPersona([]).model(), Condition.BLIND, trials=3).run([])
    assert results.rows == []
