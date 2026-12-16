import json

import pytest
from pydantic_ai import Agent
from pydantic_ai.messages import ModelResponse, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

from evals.replay.recorder import RecordEntry, RecordingError, RecordingStore, ReplayMiss, ResponseRecorder
from evals.replay.replay import ReplayModel
from evals.replay.tags import CallScope, CallTag
from gva.core.findings import BlindAnalysis


def tag(fixture_id: str = "fx", trial: int = 0, stage: str = "blind") -> CallTag:
    return CallTag(fixture_id=fixture_id, condition="blind", stage=stage, trial=trial)


def scripted(text: str = "ok") -> FunctionModel:
    async def respond(messages, info: AgentInfo) -> ModelResponse:
        args = {"reasoning": text, "claims": []}
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, args)])

    return FunctionModel(respond)


async def ask(model, prompt: str, call: CallTag):
    agent = Agent(model, output_type=BlindAnalysis)
    with CallScope(call):
        return (await agent.run(prompt)).output


async def test_record_then_replay_gives_identical_output(tmp_path):
    path = tmp_path / "rec.jsonl"
    recorded = await ask(ResponseRecorder(scripted("hello"), path, "synthetic:test"), "evidence", tag())
    store = RecordingStore.load(path)
    assert len(store) == 1 and store.provenances() == {"synthetic:test"}
    replayed = await ask(ReplayModel(store), "evidence", tag())
    assert replayed == recorded


async def test_missing_key_raises_replay_miss(tmp_path):
    path = tmp_path / "rec.jsonl"
    await ask(ResponseRecorder(scripted(), path, "synthetic:test"), "p", tag("a"))
    with pytest.raises(ReplayMiss, match="no recording"):
        await ask(ReplayModel(RecordingStore.load(path)), "p", tag("b"))


async def test_untagged_call_rejected_on_record(tmp_path):
    agent = Agent(ResponseRecorder(scripted(), tmp_path / "r.jsonl", "x"), output_type=BlindAnalysis)
    with pytest.raises(RecordingError, match="outside a CallScope"):
        await agent.run("p")


async def test_untagged_call_rejected_on_replay():
    agent = Agent(ReplayModel(RecordingStore({})), output_type=BlindAnalysis)
    with pytest.raises(ReplayMiss):
        await agent.run("p")


def test_corrupt_line_names_line_number(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text('{"key": 1}\n')
    with pytest.raises(RecordingError, match="line 1"):
        RecordingStore.load(path)
    path.write_text("not json at all\n")
    with pytest.raises(RecordingError, match="line 1"):
        RecordingStore.load(path)


async def test_duplicate_key_rejected(tmp_path):
    path = tmp_path / "rec.jsonl"
    await ask(ResponseRecorder(scripted(), path, "x"), "p", tag())
    line = path.read_text().splitlines()[0]
    path.write_text(line + "\n" + line + "\n")
    with pytest.raises(RecordingError, match="repeats key"):
        RecordingStore.load(path)


async def test_prompt_drift_counted_when_lenient_and_refused_when_strict(tmp_path):
    path = tmp_path / "rec.jsonl"
    await ask(ResponseRecorder(scripted(), path, "x"), "original prompt", tag())
    lenient = ReplayModel(RecordingStore.load(path))
    await ask(lenient, "changed prompt", tag())
    assert lenient.drift == ["fx|blind|blind|0#0"]
    with pytest.raises(ReplayMiss, match="prompt changed"):
        await ask(ReplayModel(RecordingStore.load(path), strict=True), "changed prompt", tag())


async def test_binary_garbage_in_response_text_roundtrips(tmp_path):
    path = tmp_path / "rec.jsonl"
    nasty = "\x00\x1b[31m‮퟿<!-- -->" + "A" * 50_000
    recorded = await ask(ResponseRecorder(scripted(nasty), path, "x"), "p", tag())
    assert (await ask(ReplayModel(RecordingStore.load(path)), "p", tag())).reasoning == recorded.reasoning


async def test_blank_lines_are_skipped(tmp_path):
    path = tmp_path / "rec.jsonl"
    await ask(ResponseRecorder(scripted(), path, "x"), "p", tag())
    path.write_text("\n" + path.read_text() + "\n\n")
    assert len(RecordingStore.load(path)) == 1


def test_missing_file_is_a_recording_error(tmp_path):
    with pytest.raises(RecordingError, match="not found"):
        RecordingStore.load(tmp_path / "nope.jsonl")


async def test_entry_format_fields_are_stable(tmp_path):
    path = tmp_path / "rec.jsonl"
    await ask(ResponseRecorder(scripted(), path, "real:model-x"), "p", tag())
    raw = json.loads(path.read_text())
    assert set(raw) == {"key", "tag", "prompt_digest", "response", "provenance"}
    assert set(raw["tag"]) == {"fixture_id", "condition", "stage", "trial"}
    assert RecordEntry.model_validate(raw).to_response().parts
