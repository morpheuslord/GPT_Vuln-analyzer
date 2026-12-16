import asyncio
from pathlib import Path

import pytest

pytest.importorskip("textual")

from gva.core.run import RunEvent  # noqa: E402
from gva.interfaces.tui.backend import LiveBackend, TuiBackend  # noqa: E402
from gva.interfaces.tui.models import LaunchRequest, SnapshotAge  # noqa: E402
from gva.interfaces.tui.state import RunState  # noqa: E402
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
    backend = LiveBackend(settings=None, workflow_dirs=[tmp_path, tmp_path / "missing"], state_path=tmp_path / "s.db")  # type: ignore[arg-type]
    assert [w.name for w in backend.workflows()] == ["a", "b"]


def test_live_stale_flag():
    assert LiveBackend.STALE_DAYS == 7.0
    assert SnapshotAge(name="x", age_days=None).stale is False


async def test_live_workflow_without_path_is_an_error(tmp_path: Path):
    backend = LiveBackend(settings=None, state_path=tmp_path / "s.db")  # type: ignore[arg-type]
    with pytest.raises(Exception, match="workflow"):
        await backend.start(LaunchRequest(kind="workflow", name="x"), FakeBus(), "r")
