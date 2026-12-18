from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from gva.core.evidence import DeterministicReport
from gva.core.run import RunContext
from gva.core.tool import RawObservation
from gva.errors import GVAError
from gva.settings import LLMMode, Settings
from gva.workflow.llm import StepLlmStage
from gva.workflow.schema import LLMConfig, Step
from tests.workflow.fakes import FakeBus, FakeGuard, FakePipeline, ProbeTool


def observations(n: int) -> list[tuple[RawObservation, DeterministicReport]]:
    out = []
    for i in range(n):
        host = f"vuln{i}.example.com"
        raw = RawObservation(tool="probe", subject=host, data={}, collected_at=datetime.now(UTC))
        out.append((raw, ProbeTool().analyse(raw)))
    return out


def ctx() -> RunContext:
    return RunContext("r", Settings(), FakeGuard(None), LLMMode.OFF, [], FakeBus())  # type: ignore[arg-type]


def stage(pipeline: FakePipeline, llm: LLMConfig | None = None, **settings: Any) -> StepLlmStage:
    return StepLlmStage(pipeline, Settings(**settings), llm or LLMConfig())  # type: ignore[arg-type]


def step(**kw: Any) -> Step:
    return Step.model_validate({"id": "s", "tool": "probe", **kw})


async def test_sixty_items_batch_25_gives_three_calls() -> None:
    pipe = FakePipeline()
    ledger = await stage(pipe).run(step(), ProbeTool(), observations(60), ctx())
    assert pipe.chunks == [25, 25, 10] and len(ledger.findings) == 60  # one finding per subject, never merged


async def test_step_batch_beats_workflow_beats_settings() -> None:
    pipe = FakePipeline()
    await stage(pipe, LLMConfig(batch_hosts=10)).run(step(), ProbeTool(), observations(25), ctx())
    assert pipe.chunks == [10, 10, 5]
    pipe = FakePipeline()
    await stage(pipe, LLMConfig(batch_hosts=10)).run(
        step(llm={"batch_hosts": 20}), ProbeTool(), observations(25), ctx()
    )
    assert pipe.chunks == [20, 5]


async def test_no_observations_no_calls() -> None:
    pipe = FakePipeline()
    ledger = await stage(pipe).run(step(), ProbeTool(), [], ctx())
    assert pipe.chunks == [] and ledger.findings == []


async def test_failed_llm_chunk_is_rerun_without_the_model() -> None:
    pipe = FakePipeline()
    pipe.fail_on_call = {1}
    llm = LLMConfig(mode=LLMMode.BLIND_REVEAL, providers=["claude"])
    ledger = await stage(pipe, llm).run(step(), ProbeTool(), observations(60), ctx())
    # every deterministic finding survives; the error is recorded; the retry ran with the LLM off
    assert len(ledger.findings) == 60 and list(ledger.errors) == ["s[1]"]
    assert pipe.chunks == [25, 25, 25, 10] and pipe.modes[2] is LLMMode.OFF


async def test_pipeline_failure_with_llm_off_raises_instead_of_dropping_findings() -> None:
    pipe = FakePipeline()
    pipe.fail_on_call = {0}
    with pytest.raises(GVAError, match="deterministic findings could not be recorded"):
        await stage(pipe).run(step(), ProbeTool(), observations(3), ctx())


async def test_failure_of_the_fallback_too_raises() -> None:
    pipe = FakePipeline()
    pipe.fail_on_call = {0, 1}
    llm = LLMConfig(mode=LLMMode.SEEDED, providers=["claude"])
    with pytest.raises(GVAError):
        await stage(pipe, llm).run(step(), ProbeTool(), observations(3), ctx())


async def test_unusable_providers_are_dropped_and_reported() -> None:
    pipe = FakePipeline()

    def usable(names: list[str]) -> tuple[list[str], dict[str, str]]:
        return [n for n in names if n == "claude"], {n: "no key" for n in names if n != "claude"}

    llm = LLMConfig(mode=LLMMode.BLIND_REVEAL, providers=["claude", "openai"])
    staged = StepLlmStage(pipe, Settings(), llm, usable=usable)  # type: ignore[arg-type]
    ledger = await staged.run(step(), ProbeTool(), observations(1), ctx())
    assert ledger.errors == {"s: provider openai": "no key"} and pipe.modes == [LLMMode.BLIND_REVEAL]
    only_dead = StepLlmStage(pipe, Settings(), LLMConfig(providers=["openai"]), usable=usable)  # type: ignore[arg-type]
    await only_dead.run(step(llm={"mode": "seeded"}), ProbeTool(), observations(1), ctx())
    assert pipe.modes[-1] is LLMMode.OFF


@pytest.mark.parametrize(
    "step_llm,wf_llm,providers,expected",
    [
        (None, {}, [], LLMMode.OFF),
        (None, {}, ["claude"], LLMMode.BLIND_REVEAL),
        ({"mode": "off"}, {"mode": "blind-reveal"}, ["claude"], LLMMode.OFF),
        (False, {"mode": "seeded"}, [], LLMMode.OFF),
        (None, {"mode": "seeded"}, [], LLMMode.SEEDED),
    ],
)
def test_mode_resolution(step_llm: Any, wf_llm: dict[str, Any], providers: list[str], expected: LLMMode) -> None:
    kw: dict[str, Any] = {} if step_llm is None else {"llm": step_llm}
    wf = LLMConfig(**wf_llm, providers=providers or None)
    assert stage(FakePipeline(), wf).mode_for(step(**kw), ProbeTool()) is expected


async def test_pipeline_sees_resolved_mode_and_providers() -> None:
    pipe = FakePipeline()
    await stage(pipe, LLMConfig(mode=LLMMode.SEEDED, providers=["claude"])).run(
        step(), ProbeTool(), observations(1), ctx()
    )
    assert pipe.modes == [LLMMode.SEEDED]


def test_batch_hosts_zero_is_rejected_by_schema() -> None:
    with pytest.raises(ValueError):
        LLMConfig(batch_hosts=0)
