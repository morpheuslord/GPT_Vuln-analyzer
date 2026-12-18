import contextlib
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


def fenced(tag_value: str, body: str) -> list:
    from pydantic_ai.messages import ModelRequest, UserPromptPart

    text = (
        f"Below is the evidence, as JSON between the markers tagged {tag_value}.\n"
        f"<<EVIDENCE {tag_value}>>\n{body}\n<<END EVIDENCE {tag_value}>>"
    )
    return [ModelRequest(parts=[UserPromptPart(content=text)])]


def test_digest_ignores_the_random_fence_tag_but_not_the_evidence():
    from evals.replay.recorder import prompt_digest

    assert prompt_digest(fenced("0a1b2c3d4e5f6a7b", '{"x": 1}')) == prompt_digest(
        fenced("ffffffffffffffff", '{"x": 1}')
    )
    assert prompt_digest(fenced("0a1b2c3d4e5f6a7b", '{"x": 1}')) != prompt_digest(
        fenced("0a1b2c3d4e5f6a7b", '{"x": 2}')
    )


async def test_replay_miss_is_kept_on_the_scope_even_if_the_caller_swallows_it(tmp_path):
    scope = CallScope(tag())
    agent = Agent(ReplayModel(RecordingStore({})), output_type=BlindAnalysis)
    # The pipeline would file the miss as a provider failure; here the caller just drops it.
    with scope, contextlib.suppress(ReplayMiss):
        await agent.run("p")
    assert isinstance(scope.failure, ReplayMiss)


async def test_write_failure_is_a_recording_error_kept_on_the_scope(tmp_path):
    scope = CallScope(tag())
    agent = Agent(ResponseRecorder(scripted(), tmp_path, "x"), output_type=BlindAnalysis)  # a directory, not a file
    with scope, pytest.raises(RecordingError, match="could not write"):
        await agent.run("p")
    assert isinstance(scope.failure, RecordingError)


async def test_recorder_scrubs_environment_keys_and_key_shapes(tmp_path, monkeypatch):
    from evals.replay.recorder import SecretScrubber

    env_key = "unit-test-provider-" + "x" * 24
    shaped = "sk-" + "Q" * 32
    monkeypatch.setenv("SOME_PROVIDER_API_KEY", env_key)
    path = tmp_path / "rec.jsonl"
    await ask(ResponseRecorder(scripted(f"leak {env_key} and {shaped}"), path, "x"), "p", tag())
    text = path.read_text()
    assert env_key not in text and shaped not in text and SecretScrubber.REDACTED in text
    # The scrubbed recording still loads and replays.
    assert "leak" in (await ask(ReplayModel(RecordingStore.load(path)), "p", tag())).reasoning


async def test_load_refuses_a_recording_holding_a_key_shape(tmp_path):
    path = tmp_path / "rec.jsonl"
    await ask(ResponseRecorder(scripted("fine"), path, "x"), "p", tag())
    planted = path.read_text().replace("fine", "AKIA" + "B" * 16)
    path.write_text(planted)
    with pytest.raises(RecordingError, match="API key"):
        RecordingStore.load(path)


def test_scrubber_ignores_short_or_empty_environment_values(monkeypatch):
    from evals.replay.recorder import SecretScrubber

    monkeypatch.setenv("EMPTY_TOKEN", "")
    monkeypatch.setenv("SHORT_KEY", "abc")
    scrubber = SecretScrubber()
    assert scrubber.scrub("abc plain text") == "abc plain text"


def test_committed_recordings_and_fixtures_hold_no_key_shapes():
    from pathlib import Path

    from evals.replay.recorder import SecretScrubber

    root = Path(__file__).resolve().parents[2]
    files = [*root.joinpath("tests/fixtures/corpora").rglob("*.json"), *root.joinpath("evals").rglob("*.jsonl")]
    assert files
    for file in files:
        assert not SecretScrubber.looks_secret(file.read_text(encoding="utf-8", errors="replace")), file
