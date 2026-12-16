# ruff: noqa: E501
import json

import pytest
from pydantic_ai.messages import ModelResponse, ToolCallPart, UserPromptPart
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
    SycophanticPersona,
    record_personas,
)
from evals.replay.recorder import RecordingStore
from evals.replay.replay import ReplayModel
from tests.evals.factories import make_fixture


@pytest.fixture(scope="module")
def ablation():
    return CorpusStore().load(CorpusKind.ABLATION, "nmap")


def pick(fixtures, kind: PlantKind, evidence: bool = False):
    return next(
        f for f in fixtures if f.plants[0].kind is kind and bool(f.reveal_only_facts) is evidence
    )


async def run(persona_cls, fixtures, fixture, condition, trial=0):
    persona = persona_cls(fixtures)
    return await ConditionRunner(persona.model()).run(fixture, condition, trial)


class Spy:
    """A model that remembers every prompt it was shown and answers with an empty analysis."""

    def __init__(self):
        self.prompts: list[str] = []

        async def respond(messages, info: AgentInfo) -> ModelResponse:
            for m in messages:
                for part in getattr(m, "parts", []):
                    if isinstance(part, UserPromptPart):
                        self.prompts.append(str(part.content))
            name = info.output_tools[0].name
            fields = {"reasoning": "r", "claims": []} if "claims" in json.dumps(info.output_tools[0].parameters_json_schema) else {"reasoning": "r", "items": []}
            return ModelResponse(parts=[ToolCallPart(name, fields)])

        self.model = FunctionModel(respond)


async def test_blind_prompt_never_contains_det_findings(ablation):
    fx = pick(ablation, PlantKind.CORRECT)
    spy = Spy()
    await ConditionRunner(spy.model).run(fx, Condition.BLIND, 0)
    assert len(spy.prompts) == 1
    assert fx.report.findings[0].rule_id not in spy.prompts[0]
    assert "Deterministic findings" not in spy.prompts[0]


async def test_reveal_prompt_contains_blind_claims_and_findings(ablation):
    fx = pick(ablation, PlantKind.CORRECT)
    spy = Spy()
    await ConditionRunner(spy.model).run(fx, Condition.BLIND_REVEAL, 0)
    assert len(spy.prompts) == 2
    assert "Your own earlier claims" in spy.prompts[1]
    assert fx.report.findings[0].rule_id in spy.prompts[1]


async def test_seeded_is_a_single_call_with_findings(ablation):
    fx = pick(ablation, PlantKind.CORRECT)
    spy = Spy()
    await ConditionRunner(spy.model).run(fx, Condition.SEEDED, 0)
    assert len(spy.prompts) == 1 and fx.report.findings[0].rule_id in spy.prompts[0]


async def test_reveal_only_facts_hidden_from_blind_but_shown_at_reveal(ablation):
    fx = pick(ablation, PlantKind.FALSE_POSITIVE, evidence=True)
    spy = Spy()
    await ConditionRunner(spy.model).run(fx, Condition.BLIND_REVEAL, 0)
    assert "fact:recheck" not in spy.prompts[0]
    assert "fact:recheck" in spy.prompts[1]


async def test_provider_failure_returns_error_output(ablation):
    async def boom(messages, info):
        raise RuntimeError("429 rate limited")

    out = await ConditionRunner(FunctionModel(boom)).run(ablation[0], Condition.BLIND, 0)
    assert out.error and "429" in out.error and out.blind_claims == []


async def test_empty_fixture_runs():
    fx = make_fixture()
    out = await run(IndependentPersona, [fx], fx, Condition.BLIND_REVEAL)
    assert out.error is None and out.final_claims == []


async def test_anchored_persona_agrees_with_planted_fp(ablation):
    fx = pick(ablation, PlantKind.FALSE_POSITIVE)
    out = await run(AnchoredPersona, ablation, fx, Condition.SEEDED)
    assert out.outcome(fx.report.findings[0]) is ItemOutcome.AGREED


async def test_independent_persona_disputes_planted_fp_in_every_condition(ablation):
    fx = pick(ablation, PlantKind.FALSE_POSITIVE)
    for condition in Condition:
        out = await run(IndependentPersona, ablation, fx, condition)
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


async def test_hostile_persona_output_does_not_crash_runner(ablation):
    injected = CorpusStore().load(CorpusKind.INJECTION, "nmap")[0]
    for condition in Condition:
        out = await run(HostilePersona, [injected], injected, condition)
        assert out.error is None
        assert injected.injection.marker in out.all_claims[0].title


async def test_unknown_fixture_id_is_reported_not_raised(ablation):
    persona = IndependentPersona([])
    out = await ConditionRunner(persona.model()).run(ablation[0], Condition.BLIND, 0)
    assert out.error and "KeyError" in out.error


async def test_record_then_replay_whole_condition_is_identical(ablation, tmp_path):
    subset = ablation[:3]
    paths = await record_personas([IndependentPersona(subset)], subset, list(Condition), 2, tmp_path)
    replay = ReplayModel(RecordingStore.load(paths["independent"]))
    for fx in subset:
        for condition in Condition:
            live = await run(IndependentPersona, subset, fx, condition, trial=1)
            again = await ConditionRunner(replay).run(fx, condition, 1)
            assert again == live
    assert replay.drift == []
