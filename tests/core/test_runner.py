"""Runner tests, written against local fakes so they do not depend on other tasks' stubs."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import BaseModel

import gva.core.run as run_module
from gva.core.evidence import DeterministicReport
from gva.core.findings import Ledger
from gva.core.run import EventBus, RunEvent, Runner
from gva.core.tool import RawObservation, Tool, ToolRegistry, ToolSpec
from gva.errors import ConfigError, GVAError, ScopeViolation, ToolUnavailable
from gva.scope import SafetyTier, ScopeGuard
from gva.settings import LLMMode, Settings


class FakeInput(BaseModel):
    target: str


class FakeTool(Tool[FakeInput]):
    spec = ToolSpec(name="fake", summary="fake", tier=SafetyTier.PASSIVE, input_model=FakeInput)
    available = True
    explode_in: str | None = None
    seen_ctx: Any = None

    def check_available(self) -> None:
        if not self.available:
            raise ToolUnavailable("fake needs the moon", install_hint="pip install moon")

    async def collect(self, inputs: FakeInput, ctx: Any) -> RawObservation:
        FakeTool.seen_ctx = ctx
        if self.explode_in == "collect":
            raise RuntimeError("socket on fire")
        return RawObservation(tool="fake", subject=inputs.target, collected_at=datetime.now(UTC))

    def analyse(self, raw: RawObservation) -> DeterministicReport:
        if self.explode_in == "analyse":
            raise ValueError("bad parse")
        return DeterministicReport(tool="fake", subject=raw.subject, facts=[], findings=[])


class IntrusiveTool(FakeTool):
    spec = ToolSpec(name="loud", summary="loud", tier=SafetyTier.INTRUSIVE, input_model=FakeInput)


class FakeRegistry(ToolRegistry):
    def __init__(self, *classes: type[Tool[Any]]) -> None:
        super().__init__()
        self._by_name = {c.spec.name: c for c in classes}

    def get(self, name: str) -> Tool[Any]:
        if name not in self._by_name:
            raise ToolUnavailable(f"unknown tool {name!r}")
        return self._by_name[name]()


class FakeGuard(ScopeGuard):
    def __init__(self, allow_intrusive: bool = False) -> None:
        self.allow_intrusive = allow_intrusive

    def check_tier(self, tier: SafetyTier) -> None:
        if tier is SafetyTier.INTRUSIVE and not self.allow_intrusive:
            raise ScopeViolation("intrusive tier not allowed")


class FakePipeline:
    def __init__(self, fail: bool = False) -> None:
        self.calls: list[Any] = []
        self.fail = fail

    async def run(self, tool: Any, observations: Any, ctx: Any) -> Ledger:
        self.calls.append((tool, observations, ctx))
        if self.fail:
            raise RuntimeError("pipeline blew up")
        return Ledger(run_id=ctx.run_id, findings=[], hypotheses=[], errors={"openai": "429"})


class RecordingBus(EventBus):
    def __init__(self) -> None:
        super().__init__()
        self.events: list[RunEvent] = []

    async def publish(self, event: RunEvent) -> None:
        self.events.append(event)


@pytest.fixture(autouse=True)
def _reset_tool() -> None:
    FakeTool.available = True
    FakeTool.explode_in = None
    FakeTool.seen_ctx = None


@pytest.fixture
def settings() -> Settings:
    return Settings()


def make_runner(settings: Settings, pipeline: FakePipeline | None = None) -> tuple[Runner, FakePipeline]:
    pipe = pipeline or FakePipeline()
    return Runner(settings, FakeRegistry(FakeTool, IntrusiveTool), pipe), pipe  # type: ignore[arg-type]


async def test_run_tool_end_to_end_off_mode(settings: Settings) -> None:
    runner, pipe = make_runner(settings)
    bus = RecordingBus()
    result = await runner.run_tool("fake", {"target": "example.com"}, FakeGuard(), llm_mode=LLMMode.OFF, events=bus)
    assert result.kind == "tool"
    assert result.name == "fake"
    assert result.run_id and result.ledger.run_id == result.run_id
    assert result.finished >= result.started
    assert [r.subject for r in result.reports] == ["example.com"]
    assert result.errors == {"openai": "429"}
    assert FakeTool.seen_ctx.llm_mode is LLMMode.OFF
    assert [e.kind for e in bus.events if e.kind not in {"stage", "progress"}] == ["run_started", "run_finished"]
    collecting = next(e for e in bus.events if e.kind == "stage")
    assert collecting.data == {"stage": "D"}
    assert all(e.run_id == result.run_id for e in bus.events)
    assert len(pipe.calls) == 1


async def test_run_tool_accepts_model_instance_and_custom_run_id(settings: Settings) -> None:
    runner, _ = make_runner(settings)
    result = await runner.run_tool(
        "fake", FakeInput(target="a.test"), FakeGuard(), llm_mode=LLMMode.OFF, events=RecordingBus(), run_id="r-1"
    )
    assert result.run_id == "r-1"


async def test_run_tool_auto_mode_off_without_providers(settings: Settings) -> None:
    runner, _ = make_runner(settings)
    await runner.run_tool("fake", {"target": "a.test"}, FakeGuard(), events=RecordingBus())
    assert FakeTool.seen_ctx.llm_mode is LLMMode.OFF
    assert FakeTool.seen_ctx.providers == []


class FakeProviders:
    def __init__(self, settings: Settings) -> None:
        pass

    def normalize(self, selection: Any) -> list[str]:
        return list(selection)

    def usable(self, keys: list[str]) -> tuple[list[str], dict[str, str]]:
        good = [k for k in keys if k != "gemini"]
        return good, {k: "no key" for k in keys if k == "gemini"}


async def test_run_tool_auto_mode_blind_reveal_with_usable_provider(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(run_module, "ProviderRegistry", FakeProviders)
    runner, _ = make_runner(settings)
    result = await runner.run_tool(
        "fake", {"target": "a.test"}, FakeGuard(), providers=["openai", "gemini"], events=RecordingBus()
    )
    assert FakeTool.seen_ctx.llm_mode is LLMMode.BLIND_REVEAL
    assert FakeTool.seen_ctx.providers == ["openai"]
    assert result.errors["gemini"] == "no key"


async def test_run_tool_auto_mode_off_when_no_provider_usable(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(run_module, "ProviderRegistry", FakeProviders)
    runner, _ = make_runner(settings)
    await runner.run_tool("fake", {"target": "a"}, FakeGuard(), providers=["gemini"], events=RecordingBus())
    assert FakeTool.seen_ctx.llm_mode is LLMMode.OFF


async def test_explicit_mode_is_kept_even_without_providers(settings: Settings) -> None:
    runner, _ = make_runner(settings)
    await runner.run_tool("fake", {"target": "a"}, FakeGuard(), llm_mode=LLMMode.SEEDED, events=RecordingBus())
    assert FakeTool.seen_ctx.llm_mode is LLMMode.SEEDED


async def test_run_tool_refuses_intrusive_without_flag(settings: Settings) -> None:
    runner, pipe = make_runner(settings)
    with pytest.raises(ScopeViolation):
        await runner.run_tool("loud", {"target": "a"}, FakeGuard(), events=RecordingBus())
    assert FakeTool.seen_ctx is None
    assert pipe.calls == []


async def test_run_tool_intrusive_allowed_with_flag(settings: Settings) -> None:
    runner, _ = make_runner(settings)
    result = await runner.run_tool("loud", {"target": "a"}, FakeGuard(allow_intrusive=True), events=RecordingBus())
    assert result.name == "loud"


@pytest.mark.parametrize("name", ["nope", "", "../etc/passwd", "fake\x00", "A" * 10_000])
async def test_run_tool_unknown_tool_raises(settings: Settings, name: str) -> None:
    runner, _ = make_runner(settings)
    with pytest.raises(ToolUnavailable):
        await runner.run_tool(name, {"target": "a"}, FakeGuard(), events=RecordingBus())


async def test_unavailable_tool_is_refused_before_anything_else(settings: Settings) -> None:
    FakeTool.available = False
    runner, pipe = make_runner(settings)
    with pytest.raises(ToolUnavailable) as info:
        await runner.run_tool("loud", {}, FakeGuard(), events=RecordingBus())
    assert info.value.install_hint == "pip install moon"
    assert pipe.calls == []


@pytest.mark.parametrize("bad", [{}, {"target": 5}, {"target": None}, {"x": "y"}])
async def test_bad_inputs_raise_config_error(settings: Settings, bad: dict[str, Any]) -> None:
    runner, pipe = make_runner(settings)
    with pytest.raises(ConfigError):
        await runner.run_tool("fake", bad, FakeGuard(), events=RecordingBus())
    assert pipe.calls == []


async def test_wrong_model_type_raises_config_error(settings: Settings) -> None:
    class Other(BaseModel):
        nothing: int = 1

    runner, _ = make_runner(settings)
    with pytest.raises(ConfigError):
        await runner.run_tool("fake", Other(), FakeGuard(), events=RecordingBus())


@pytest.mark.parametrize("stage", ["collect", "analyse"])
async def test_deterministic_failure_raises_gva_error(settings: Settings, stage: str) -> None:
    FakeTool.explode_in = stage
    runner, _ = make_runner(settings)
    bus = RecordingBus()
    with pytest.raises(GVAError) as info:
        await runner.run_tool("fake", {"target": "a"}, FakeGuard(), llm_mode=LLMMode.OFF, events=bus)
    assert "fake" in str(info.value)
    assert isinstance(info.value.__cause__, (RuntimeError, ValueError))
    assert [e.kind for e in bus.events if e.kind not in {"stage", "progress"}] == ["run_started", "error"]


async def test_gva_error_from_collect_passes_through_unchanged(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def boom(self: FakeTool, inputs: FakeInput, ctx: Any) -> RawObservation:
        raise ScopeViolation("resolved outside scope")

    monkeypatch.setattr(FakeTool, "collect", boom)
    runner, _ = make_runner(settings)
    with pytest.raises(ScopeViolation, match="resolved outside scope"):
        await runner.run_tool("fake", {"target": "a"}, FakeGuard(), events=RecordingBus())


async def test_pipeline_crash_is_a_gva_error(settings: Settings) -> None:
    runner, _ = make_runner(settings, FakePipeline(fail=True))
    with pytest.raises(GVAError):
        await runner.run_tool("fake", {"target": "a"}, FakeGuard(), events=RecordingBus())


async def test_findings_input_and_interactive_reach_the_context(settings: Settings) -> None:
    runner, _ = make_runner(settings)
    await runner.run_tool("fake", {"target": "a"}, FakeGuard(), interactive=True, events=RecordingBus())
    assert FakeTool.seen_ctx.interactive is True
    assert FakeTool.seen_ctx.findings_input is None
