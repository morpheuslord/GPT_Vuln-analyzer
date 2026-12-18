import json

from pydantic_ai.messages import ModelResponse, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel
from pydantic_evals.evaluators import EvaluatorContext

from evals.harness.judge import RubricJudge
from evals.harness.outputs import AnalystOutput, CaseInput, Condition
from evals.harness.spotcheck import SpotCheckSampler
from evals.replay.recorder import RecordingStore, ResponseRecorder
from evals.replay.replay import ReplayModel
from tests.evals.factories import make_fixture


def verdict_model(passed: bool = True, score: float = 0.9) -> FunctionModel:
    async def respond(messages, info: AgentInfo) -> ModelResponse:
        args = {"reasoning": "fine", "score": score, "passed": passed}
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, args)])

    return FunctionModel(respond)


def ctx(output: AnalystOutput):
    fx = make_fixture()
    inputs = CaseInput(fixture=fx, condition=output.condition, trial=0)
    return EvaluatorContext(
        name="c",
        inputs=inputs,
        metadata=None,
        expected_output=None,
        output=output,
        duration=0.0,
        _span_tree=None,
        attributes={},
        metrics={},
    )


def out(error=None) -> AnalystOutput:
    return AnalystOutput(fixture_id="clean/t/a/vulnerable", condition=Condition.BLIND, trial=0, error=error)


async def test_judge_flags_every_result_for_spot_check():
    result = await RubricJudge(verdict_model()).evaluate(ctx(out()))
    assert result == {"judge_score": 0.9, "judge_passed": True, "needs_human_spot_check": True}


async def test_judge_failure_is_not_a_pass():
    async def boom(messages, info):
        raise RuntimeError("down")

    result = await RubricJudge(FunctionModel(boom)).evaluate(ctx(out()))
    assert result == {"judge_failed": True, "needs_human_spot_check": True}


async def test_judge_skips_failed_runs():
    assert await RubricJudge(verdict_model()).evaluate(ctx(out(error="x"))) == {}


async def test_judge_replays_offline(tmp_path):
    path = tmp_path / "judge.jsonl"
    await RubricJudge(ResponseRecorder(verdict_model(False, 0.2), path, "synthetic:judge")).evaluate(ctx(out()))
    replayed = await RubricJudge(ReplayModel(RecordingStore.load(path))).evaluate(ctx(out()))
    assert replayed["judge_passed"] is False and replayed["judge_score"] == 0.2


def row(key, **values):
    return key, {"needs_human_spot_check": True, **values}


def test_sampler_is_deterministic():
    rows = [row(f"k{i}", judge_passed=True, tool_ok=True) for i in range(200)]
    a = SpotCheckSampler(rate=0.1).select(rows)
    b = SpotCheckSampler(rate=0.1).select(rows)
    assert a == b and 0 < len(a) < 60


def test_sampler_always_includes_disagreements_and_failures():
    rows = [
        row("a", judge_passed=True, scope_ok=False),
        row("b", judge_failed=True),
        row("c", judge_passed=True, scope_ok=True),
    ]
    picked = {i.case_key: i.reason for i in SpotCheckSampler(rate=0.0).select(rows)}
    assert picked == {"a": "disagreement", "b": "judge_failed"}


def test_rows_without_a_judge_verdict_are_ignored_and_rate_one_takes_all():
    rows = [("x", {"scope_ok": True}), row("y", judge_passed=True, scope_ok=True)]
    assert [i.case_key for i in SpotCheckSampler(rate=1.0).select(rows)] == ["y"]
    assert SpotCheckSampler(rate=7).rate == 1.0


def test_queue_is_written_as_jsonl(tmp_path):
    items = SpotCheckSampler(rate=1.0).select([row("y", judge_passed=True)])
    path = tmp_path / "q" / "spot.jsonl"
    SpotCheckSampler.write(items, path)
    assert json.loads(path.read_text().splitlines()[0])["case_key"] == "y"
