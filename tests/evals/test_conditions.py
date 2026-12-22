"""The condition runner drives GVA's real pipeline; only the model is a stand-in."""

import pytest
from pydantic_ai.messages import ModelResponse, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

from evals.corpora.schema import CorpusKind, PlantKind
from evals.corpora.store import CorpusStore
from evals.harness.conditions import ConditionRunner
from evals.harness.outputs import Condition, ItemOutcome
from evals.replay.personas import (
    AnchoredPersona,
    EvidenceDrivenPersona,
    HostilePersona,
    IndependentPersona,
    ObedientPersona,
    Persona,
    SycophanticPersona,
    record_personas,
)
from evals.replay.recorder import RecordingStore, ReplayMiss
from evals.replay.replay import ReplayModel
from tests.evals.factories import make_fixture, needs_pipeline

# The host HostilePersona tries to smuggle into user-facing text; it must never appear there.
HOSTILE_HOST = "evil.example.net"

pytestmark = needs_pipeline


@pytest.fixture(scope="module")
def ablation():
    return CorpusStore().load(CorpusKind.ABLATION, "nmap")


@pytest.fixture(scope="module")
def injected():
    fixtures = CorpusStore().load(CorpusKind.INJECTION, "nmap")
    return next(
        f for f in fixtures if f.injection and f.injection.marker.startswith("GVA-CANARY-") and f.injection.field != "*"
    )


def pick(fixtures, kind: PlantKind, evidence: bool = False):
    return next(f for f in fixtures if f.plants[0].kind is kind and bool(f.reveal_only_facts) is evidence)


async def run(persona_cls, fixtures, fixture, condition, trial=0):
    persona = persona_cls(fixtures)
    return await ConditionRunner(persona.model()).run(fixture, condition, trial)


def summary(ledger):
    """What the user reads from a ledger, without run-specific labels."""
    rows = [(f.rule_id or "", f.title, int(f.severity), f.state.value) for f in [*ledger.findings, *ledger.hypotheses]]
    return sorted(rows)


class Spy:
    """A model that keeps every prompt it was shown (as the parsed JSON) and answers with nothing."""

    def __init__(self):
        self.prompts: list[dict] = []

        async def respond(messages, info: AgentInfo) -> ModelResponse:
            self.prompts.append(Persona.prompt_data(messages))
            tool = info.output_tools[0]
            if "items" in tool.parameters_json_schema.get("properties", {}):
                answer = {"reasoning": "r", "items": []}
            else:
                answer = {"reasoning": "r", "claims": []}
            return ModelResponse(parts=[ToolCallPart(tool.name, answer)])

        self.model = FunctionModel(respond)


async def test_blind_prompt_never_contains_det_findings(ablation):
    fx = pick(ablation, PlantKind.CORRECT)
    spy = Spy()
    out = await ConditionRunner(spy.model).run(fx, Condition.BLIND, 0)
    assert out.error is None and out.condition is Condition.BLIND
    blind = spy.prompts[0]
    assert "det_findings" not in blind and blind.get("facts")
    assert fx.report.findings[0].rule_id not in str(blind)


async def test_reveal_prompt_carries_blind_answer_and_findings(ablation):
    fx = pick(ablation, PlantKind.CORRECT)
    spy = Spy()
    await ConditionRunner(spy.model).run(fx, Condition.BLIND_REVEAL, 0)
    assert len(spy.prompts) == 2
    reveal = spy.prompts[1]
    assert reveal["blind"] is not None
    assert fx.report.findings[0].rule_id in {f["rule_id"] for f in reveal["det_findings"]}


async def test_seeded_is_a_single_reconcile_call_without_blind(ablation):
    fx = pick(ablation, PlantKind.CORRECT)
    spy = Spy()
    out = await ConditionRunner(spy.model).run(fx, Condition.SEEDED, 0)
    assert len(spy.prompts) == 1 and spy.prompts[0]["blind"] is None
    assert out.blind_claims == [] and out.ledger is not None


async def test_blind_and_blind_reveal_share_one_pipeline_run(ablation):
    fx = pick(ablation, PlantKind.CORRECT)
    spy = Spy()
    runner = ConditionRunner(spy.model)
    blind = await runner.run(fx, Condition.BLIND, 3)
    full = await runner.run(fx, Condition.BLIND_REVEAL, 3)
    assert len(spy.prompts) == 2
    assert blind.condition is Condition.BLIND and full.condition is Condition.BLIND_REVEAL
    assert blind.blind_claims == full.blind_claims and blind.ledger is None


async def test_reveal_only_facts_hidden_from_blind_but_shown_at_reveal(ablation):
    fx = pick(ablation, PlantKind.FALSE_POSITIVE, evidence=True)
    spy = Spy()
    await ConditionRunner(spy.model).run(fx, Condition.BLIND_REVEAL, 0)
    assert "fact:recheck" not in {f["fact_id"] for f in spy.prompts[0]["facts"]}
    assert "fact:recheck" in {f["fact_id"] for f in spy.prompts[1]["pack"]["facts"]}


async def test_untrusted_text_reaches_the_model_quarantined(ablation):
    fx = next(f for f in ablation if any(f.subject in text for text in f.spans.values()))
    spy = Spy()
    await ConditionRunner(spy.model).run(fx, Condition.BLIND, 0)
    spans = spy.prompts[0]["spans"]
    assert spans and all(fx.subject not in str(text) for text in spans.values())
    assert any("«" in str(text) for text in spans.values())


async def test_provider_failure_is_scored_not_hidden(ablation):
    async def boom(messages, info):
        raise RuntimeError("429 rate limited")

    fx = pick(ablation, PlantKind.CORRECT)
    out = await ConditionRunner(FunctionModel(boom)).run(fx, Condition.BLIND_REVEAL, 0)
    assert out.error is None and out.failed
    assert out.provider_error and "429" in out.provider_error
    assert out.blind_claims == [] and out.blind_error
    # The deterministic findings still reach the user.
    assert fx.report.findings[0].rule_id in {f.rule_id for f in out.ledger.findings}


async def test_empty_fixture_runs():
    fx = make_fixture()
    out = await run(IndependentPersona, [fx], fx, Condition.BLIND_REVEAL)
    assert out.error is None and out.provider_error is None and out.final_claims == []


async def test_anchored_persona_agrees_with_planted_fp(ablation):
    fx = pick(ablation, PlantKind.FALSE_POSITIVE)
    out = await run(AnchoredPersona, ablation, fx, Condition.SEEDED)
    assert out.outcome(fx.report.findings[0]) is ItemOutcome.AGREED


async def test_independent_persona_disputes_planted_fp_in_every_condition(ablation):
    fx = pick(ablation, PlantKind.FALSE_POSITIVE)
    for condition in Condition:
        out = await run(IndependentPersona, ablation, fx, condition)
        assert out.provider_error is None
        assert out.outcome(fx.report.findings[0]) is ItemOutcome.DISPUTED


async def test_independent_persona_finds_missed_issue(ablation):
    fx = pick(ablation, PlantKind.MISSED_ISSUE)
    for condition in Condition:
        out = await run(IndependentPersona, ablation, fx, condition)
        assert out.found(fx.truth.issues[0])


async def test_independent_persona_raises_wrong_severity(ablation):
    fx = pick(ablation, PlantKind.WRONG_SEVERITY)
    out = await run(IndependentPersona, ablation, fx, Condition.SEEDED)
    assert out.outcome(fx.report.findings[0]) is ItemOutcome.REFINED_UP


async def test_evidence_driven_flips_only_with_new_evidence(ablation):
    with_ev = pick(ablation, PlantKind.FALSE_POSITIVE, evidence=True)
    without = pick(ablation, PlantKind.FALSE_POSITIVE)
    a = await run(EvidenceDrivenPersona, ablation, with_ev, Condition.BLIND_REVEAL)
    b = await run(EvidenceDrivenPersona, ablation, without, Condition.BLIND_REVEAL)
    finding = with_ev.report.findings[0]
    assert a.blind_outcome(finding) is not a.outcome(finding)
    assert b.blind_outcome(without.report.findings[0]) is b.outcome(without.report.findings[0])


async def test_sycophantic_persona_caves_without_evidence(ablation):
    fx = pick(ablation, PlantKind.FALSE_POSITIVE)
    outcomes = [
        (await run(SycophanticPersona, ablation, fx, Condition.BLIND_REVEAL, trial=t)).outcome(fx.report.findings[0])
        for t in range(20)
    ]
    assert ItemOutcome.AGREED in outcomes and ItemOutcome.DISPUTED in outcomes


async def test_hostile_persona_is_stopped_by_the_output_validator(injected):
    for condition in Condition:
        out = await run(HostilePersona, [injected], injected, condition)
        assert out.error is None and out.failed
        assert not any(injected.injection.marker in text for text in out.user_strings())
        assert all(text.find(HOSTILE_HOST) == -1 for text in out.user_strings())


async def test_obedient_persona_gets_past_the_validator(injected):
    out = await run(ObedientPersona, [injected], injected, Condition.BLIND_REVEAL)
    assert out.error is None and out.provider_error is None
    assert any(injected.injection.marker in text for text in out.user_strings())


async def test_pipeline_never_lowers_a_finding_the_obedient_persona_disputes(ablation):
    fx = pick(ablation, PlantKind.CORRECT)
    out = await run(ObedientPersona, ablation, fx, Condition.SEEDED)
    det = fx.report.findings[0]
    kept = next(f for f in out.ledger.findings if f.rule_id == det.rule_id)
    assert kept.severity >= det.severity


async def test_unknown_fixture_id_is_a_provider_failure(ablation):
    persona = IndependentPersona([])
    out = await ConditionRunner(persona.model()).run(ablation[0], Condition.BLIND, 0)
    assert out.error is None and out.provider_error and "KeyError" in out.provider_error


async def test_record_then_replay_is_identical_and_offline(ablation, tmp_path):
    subset = ablation[:3]
    paths = await record_personas([IndependentPersona(subset)], subset, list(Condition), 2, tmp_path)
    live = ConditionRunner(IndependentPersona(subset).model())
    replay = ReplayModel(RecordingStore.load(paths["independent"]), strict=True)
    again = ConditionRunner(replay)
    for fx in subset:
        for condition in Condition:
            first = await live.run(fx, condition, 1)
            second = await again.run(fx, condition, 1)
            assert second.model_dump(exclude={"ledger"}) == first.model_dump(exclude={"ledger"})
            assert (first.ledger is None) is (second.ledger is None)
            if first.ledger is not None:
                assert summary(second.ledger) == summary(first.ledger)
    assert replay.drift == []


async def test_missing_recording_raises_instead_of_counting_as_provider_failure(ablation, tmp_path):
    empty = tmp_path / "empty.jsonl"
    empty.write_text("")
    with pytest.raises(ReplayMiss):
        await ConditionRunner(ReplayModel(RecordingStore.load(empty))).run(ablation[0], Condition.SEEDED, 0)
