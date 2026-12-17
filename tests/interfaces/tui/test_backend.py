import asyncio
from pathlib import Path

import pytest

pytest.importorskip("textual")

from pydantic import BaseModel, Field, SecretStr  # noqa: E402

from gva.core import tool as tool_module  # noqa: E402
from gva.core.run import RunEvent  # noqa: E402
from gva.core.tool import ToolRegistry, ToolSpec  # noqa: E402
from gva.errors import ConfigError, ScopeViolation  # noqa: E402
from gva.interfaces.tui.backend import LiveBackend, TuiBackend  # noqa: E402
from gva.interfaces.tui.models import LaunchRequest, SnapshotAge  # noqa: E402
from gva.interfaces.tui.state import RunState  # noqa: E402
from gva.scope import SafetyTier, ScopeGuard  # noqa: E402
from tests.fakes.tools import EchoTool  # noqa: E402
from tests.interfaces.tui.fakes import FakeBackend, FakeBus, all_state_findings, make_result  # noqa: E402


def test_abstract_backend_cannot_be_built():
    with pytest.raises(TypeError):
        TuiBackend()  # type: ignore[abstract]


async def test_fake_publishes_events_then_returns_result():
    backend, bus = FakeBackend(), FakeBus()
    state = RunState()
    bus.subscribe(state.apply)
    result = await backend.start(LaunchRequest(kind="tool", name="tls"), bus, "r-9")
    assert result.run_id == "r-9"
    assert state.finished and state.exit_code == 0
    assert state.status("model-A", "B").value == "done"


async def test_fake_result_covers_every_state():
    findings, hyps = all_state_findings()
    states = {f.state for f in findings} | {h.state for h in hyps}
    assert len(states) == 6
    assert make_result(findings, hyps).ledger.hypotheses == hyps


async def test_backend_exception_propagates_to_caller():
    backend = FakeBackend(fail_with=RuntimeError("boom"))
    with pytest.raises(RuntimeError, match="boom"):
        await backend.start(LaunchRequest(kind="tool", name="tls"), FakeBus(), "r")


async def test_cancellation_stops_the_run():
    backend = FakeBackend(gate=asyncio.Event())
    task = asyncio.create_task(backend.start(LaunchRequest(kind="tool", name="tls"), FakeBus(), "r"))
    await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert backend.cancelled


async def test_bus_isolates_nothing_but_delivers_in_order():
    bus, seen = FakeBus(), []
    bus.subscribe(lambda e: seen.append(e.kind))
    for kind in ("run_started", "finding", "run_finished"):
        await bus.publish(RunEvent(run_id="r", kind=kind))
    assert seen == ["run_started", "finding", "run_finished"]


def test_fake_scope_and_intel():
    backend = FakeBackend()
    assert backend.scope_check("a.example.com", None).allowed
    assert not backend.scope_check("evil.test", None).allowed
    assert backend.intel_status()[0].age_days == 1.5


def test_fake_intel_error_raises():
    with pytest.raises(OSError):
        FakeBackend(intel=OSError("no db")).intel_status()


def test_live_workflows_listing(tmp_path: Path):
    (tmp_path / "a.yaml").write_text("x")
    (tmp_path / "b.yml").write_text("x")
    (tmp_path / "c.txt").write_text("x")
    backend = LiveBackend(
        settings=None,  # type: ignore[arg-type]
        workflow_dirs=[tmp_path, tmp_path / "missing"],
        state_path=tmp_path / "s.db",
    )
    assert [w.name for w in backend.workflows()] == ["a", "b"]


def test_live_stale_flag():
    assert LiveBackend.STALE_DAYS == 7.0
    assert SnapshotAge(name="x", age_days=None).stale is False


async def test_live_workflow_without_path_is_an_error(tmp_path: Path):
    backend = LiveBackend(settings=None, state_path=tmp_path / "s.db")  # type: ignore[arg-type]
    with pytest.raises(ConfigError, match="workflow"):
        await backend.start(LaunchRequest(kind="workflow", name="x"), FakeBus(), "r")


# ---- LiveBackend against a fake runner and a private tool registry ----


class CloudInput(BaseModel):
    profile: str = Field(json_schema_extra={"primary": True})
    mfa_token: SecretStr | None = None


class CloudTool(EchoTool):
    spec = ToolSpec(name="cloud", summary="Reads a cloud account.", tier=SafetyTier.PASSIVE, input_model=CloudInput)


class RecordingRunner:
    """Stands in for Runner: remembers what it was asked to run and returns a canned result."""

    def __init__(self) -> None:
        self.calls: list[dict] = []

    async def run_tool(self, name, inputs, guard, **kw):
        self.calls.append({"name": name, "inputs": inputs, "guard": guard, **kw})
        return make_result(*all_state_findings(), name=name, run_id=kw["run_id"])


@pytest.fixture
def live(tmp_path, monkeypatch):
    registry = ToolRegistry()
    registry.register(EchoTool)
    registry.register(CloudTool)
    monkeypatch.setattr(tool_module, "registry", registry)
    runner = RecordingRunner()
    backend = LiveBackend(settings=None, runner=runner, state_path=tmp_path / "state.db")  # type: ignore[arg-type]
    return backend, runner


def test_live_tools_mark_secret_fields(live):
    backend, _ = live
    tools = {t.name: t for t in backend.tools()}
    fields = {f.name: f for f in tools["cloud"].fields}
    assert fields["mfa_token"].secret and not fields["mfa_token"].required
    assert fields["profile"].primary and not fields["profile"].secret
    assert tools["cloud"].mfa_field is fields["mfa_token"]
    assert tools["echo"].mfa_field is None
    assert tools["echo"].tier == "safe_active"


def test_is_secret_sees_through_optional_and_unions():
    assert LiveBackend._is_secret(SecretStr)
    assert LiveBackend._is_secret(SecretStr | None)
    assert LiveBackend._is_secret(list[SecretStr])
    assert not LiveBackend._is_secret(str | None)
    assert not LiveBackend._is_secret(None)


async def test_live_passes_the_mfa_code_as_a_secret_input(live):
    backend, runner = live
    request = LaunchRequest(kind="tool", name="cloud", inputs={"profile": "audit"}).with_mfa(SecretStr("123456"))
    await backend.start(request, FakeBus(), "r-1")
    inputs = runner.calls[-1]["inputs"]
    assert isinstance(inputs["mfa_token"], SecretStr)
    assert inputs["mfa_token"].get_secret_value() == "123456"
    assert "123456" not in repr(inputs)
    assert runner.calls[-1]["interactive"] is False


async def test_live_drops_the_code_for_a_tool_that_does_not_take_one(live):
    backend, runner = live
    request = LaunchRequest(kind="tool", name="echo", inputs={"target": "example.com"}).with_mfa(SecretStr("1"))
    await backend.start(request, FakeBus(), "r-1")
    assert "mfa_token" not in runner.calls[-1]["inputs"]


async def test_live_builds_a_one_target_scope_and_checks_the_target(live):
    backend, runner = live
    await backend.start(LaunchRequest(kind="tool", name="echo", inputs={"target": "example.com"}), FakeBus(), "r-1")
    guard = runner.calls[-1]["guard"]
    assert isinstance(guard, ScopeGuard)
    assert guard.check_target("example.com").host == "example.com"
    with pytest.raises(ScopeViolation):
        guard.check_target("other.example.net")


async def test_live_refuses_an_out_of_scope_target_before_running(live, tmp_path):
    backend, runner = live
    scope = tmp_path / "scope.yaml"
    scope.write_text("allow:\n  domains: [example.com]\n")
    request = LaunchRequest(kind="tool", name="echo", inputs={"target": "evil.test"}, scope_path=scope)
    with pytest.raises(ScopeViolation):
        await backend.start(request, FakeBus(), "r-1")
    assert runner.calls == []


async def test_live_missing_scope_file_is_a_config_error(live, tmp_path):
    backend, runner = live
    request = LaunchRequest(
        kind="tool", name="echo", inputs={"target": "example.com"}, scope_path=tmp_path / "nope.yaml"
    )
    with pytest.raises(ConfigError):
        await backend.start(request, FakeBus(), "r-1")
    assert runner.calls == []


async def test_live_unknown_llm_mode_is_a_config_error(live):
    backend, runner = live
    request = LaunchRequest(kind="tool", name="echo", inputs={"target": "example.com"}, llm_mode="psychic")
    with pytest.raises(ConfigError, match="Unknown LLM mode"):
        await backend.start(request, FakeBus(), "r-1")
    assert runner.calls == []


async def test_live_passive_tool_input_is_not_treated_as_a_target(live):
    backend, runner = live
    request = LaunchRequest(kind="tool", name="cloud", inputs={"profile": "audit team/prod"})
    await backend.start(request, FakeBus(), "r-1")
    guard = runner.calls[-1]["guard"]
    with pytest.raises(ScopeViolation):
        guard.check_target("example.com")


async def test_live_records_tool_runs_and_diffs_against_the_previous_one(live):
    backend, _ = live
    request = LaunchRequest(kind="tool", name="echo", inputs={"target": "example.com"})
    first = await backend.start(request, FakeBus(), "r-1")
    assert len(backend.diff(first).new) == 5
    second = await backend.start(request, FakeBus(), "r-2")
    diff = backend.diff(second)
    assert diff.new == [] and len(diff.unchanged) == 5
