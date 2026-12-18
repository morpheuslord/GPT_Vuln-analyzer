"""Workflow progress: the run's step counter, fan-out item counters, retry waits, and step IDs on
every event a tool or the LLM stages publish inside a step."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from typing import Any, ClassVar

from gva.core.findings import Ledger
from gva.core.run import RunEvent
from gva.core.tool import RawObservation, ToolSpec
from gva.scope import SafetyTier
from gva.settings import LLMMode
from gva.workflow.llm import StepLlmStage
from gva.workflow.schema import LLMConfig
from gva.workflow.steps import ConcurrencyLimits, StepEvents, StepExecutor, step_context
from tests.workflow.conftest import Rig
from tests.workflow.fakes import (
    ALL_TOOLS,
    DomainIn,
    FakeBus,
    FakePipeline,
    FakeRegistry,
    FakeTool,
    FlakyTool,
    ListerTool,
    ProbeTool,
    Tracker,
)
from tests.workflow.test_engine import surface
from tests.workflow.test_llm_stage import ctx as stage_ctx
from tests.workflow.test_llm_stage import observations, step


class ChattyTool(FakeTool):
    """Reports progress the way real tools do, and also (wrongly) announces a run of its own."""

    spec: ClassVar[ToolSpec] = ToolSpec(name="chatty", summary="c", tier=SafetyTier.PASSIVE, input_model=DomainIn)
    subject_field = "domain"
    tracker: ClassVar[Tracker] = Tracker()

    async def collect(self, inputs: Any, ctx: Any) -> RawObservation:
        await ctx.progress.stage("chatty working")
        # Like the ingest tool's own stage messages: straight onto the bus, no step ID given.
        await ctx.events.publish(RunEvent(run_id=ctx.run_id, kind="stage", message="direct"))
        async with ctx.progress.task("pages", 2, "pages") as pages:
            await pages.advance(item="page 1")
            await pages.advance(item="page 2")
        await ctx.events.publish(RunEvent(run_id=ctx.run_id, kind="run_started", message="nested"))
        await ctx.events.publish(RunEvent(run_id=ctx.run_id, kind="run_finished", data={"exit_code": 0}))
        return RawObservation(tool="chatty", subject=inputs.domain, data={}, collected_at=datetime.now(UTC))


class PublishingPipeline(FakePipeline):
    """Publishes a stage event the way ``HybridPipeline`` does, straight onto ``ctx.events``."""

    async def run(self, tool: Any, observations: list[Any], ctx: Any) -> Ledger:
        await ctx.events.publish(RunEvent(run_id=ctx.run_id, kind="stage", message="quarantine", data={"stage": "Q"}))
        await ctx.progress.update("findings", current=0, total=0, unit="findings", done=True)
        return await super().run(tool, observations, ctx)


def progress(rig: Rig, task: str) -> list[RunEvent]:
    return [e for e in rig.bus.events if e.kind == "progress" and e.data["task"] == task]


async def test_tool_events_inside_a_step_carry_the_step_id(rig: Rig) -> None:
    rig.registry = FakeRegistry(*ALL_TOOLS, ChattyTool)
    rig.pipeline = PublishingPipeline()
    wf = rig.workflow([{"id": "talk", "tool": "chatty", "with": {"domain": "example.com"}}])
    await rig.engine().run(wf, events=rig.bus)  # type: ignore[arg-type]

    working = [e for e in rig.bus.events if e.message in ("chatty working", "direct")]
    assert [e.step_id for e in working] == ["talk", "talk"]
    pages = progress(rig, "pages")
    assert pages and all(e.step_id == "talk" for e in pages) and pages[-1].data["current"] == 2
    collecting = [e for e in rig.bus.events if e.kind == "stage" and e.data.get("stage") == "D"]
    assert [(e.step_id, e.message) for e in collecting] == [("talk", "chatty: collecting")]
    # The LLM stages run with the step's context too.
    quarantine = [e for e in rig.bus.events if e.kind == "stage" and e.data.get("stage") == "Q"]
    assert [e.step_id for e in quarantine] == ["talk"]
    assert [e.step_id for e in progress(rig, "findings")] == ["talk"]
    # A step never announces the run's lifecycle: one run_started, one run_finished, neither tagged.
    lifecycle = [(e.kind, e.step_id) for e in rig.bus.events if e.kind in ("run_started", "run_finished")]
    assert lifecycle == [("run_started", None), ("run_finished", None)]
    assert rig.bus.events[-1].kind == "run_finished"


async def test_run_counts_steps_as_they_finish(rig: Rig) -> None:
    ListerTool.hosts = ["vuln1.example.com", "b.example.com"]
    await rig.engine().run(surface(rig), events=rig.bus)  # type: ignore[arg-type]
    steps = progress(rig, "steps")
    assert all(e.step_id is None for e in steps)
    assert steps[0].data["current"] == 0 and steps[0].data["total"] == 3
    assert steps[-1].data["done"] and steps[-1].data["current"] == 3
    assert steps[-1].message == "3 done, 0 skipped, 0 failed"
    currents = [e.data["current"] for e in steps]
    assert currents == sorted(currents)


async def test_skipped_and_failed_steps_count_as_over(rig: Rig) -> None:
    FlakyTool.fail_times = 5
    wf = rig.workflow(
        [
            {"id": "bad", "tool": "flaky", "with": {"domain": "example.com"}},
            {"id": "after", "tool": "lister", "needs": ["bad"], "with": {"domain": "example.com"}},
            {"id": "off", "tool": "lister", "when": "${{ false }}", "with": {"domain": "example.com"}},
        ]
    )
    await rig.engine().run_detailed(wf, events=rig.bus)  # type: ignore[arg-type]
    steps = progress(rig, "steps")
    assert steps[-1].data["done"] and steps[-1].data["current"] == 3
    assert steps[-1].message == "0 done, 2 skipped, 1 failed"


async def test_fan_out_reports_items(rig: Rig) -> None:
    ListerTool.hosts = ["a.example.com", "b.example.com", "c.example.com"]
    await rig.engine().run(surface(rig), events=rig.bus)  # type: ignore[arg-type]
    items = progress(rig, "items")
    assert items and all(e.step_id == "live" for e in items)
    assert items[0].data["total"] == 3 and items[-1].data["done"] and items[-1].data["current"] == 3
    labels = {e.data["item"] for e in items if e.data["item"]}
    assert labels <= {"1: a.example.com", "2: b.example.com", "3: c.example.com"}
    # A step that does not fan out has no item counter.
    assert not [e for e in rig.bus.events if e.kind == "progress" and e.step_id == "subs"]


def test_fan_out_item_label_hides_structured_items_and_secrets() -> None:
    executor = StepExecutor(
        FakeRegistry(),  # type: ignore[arg-type]
        stage_ctx(),
        None,  # type: ignore[arg-type]
        ConcurrencyLimits(2),
        secrets={"mfa_token": "123456"},
    )
    assert executor._item_label(0, {"host": "a", "token": "x"}) == "item 1"
    assert executor._item_label(1, "code 123456 here") == "2: code [redacted] here"
    assert executor._item_label(2, "x" * 500) == "3: " + "x" * 80


async def test_retry_waits_show_as_warnings(rig: Rig) -> None:
    FlakyTool.fail_times = 2
    wf = rig.workflow([{"id": "f", "tool": "flaky", "retries": 2, "with": {"domain": "example.com"}}])
    outcome = await rig.engine().run_detailed(wf, events=rig.bus)  # type: ignore[arg-type]
    assert outcome.steps["f"].status == "ok"
    warnings = [e for e in rig.bus.events if e.kind == "warning"]
    assert [e.step_id for e in warnings] == ["f", "f"]
    assert [e.data["wait"] for e in warnings] == [0.5, 1.0]
    assert [e.data["attempt"] for e in warnings] == [1, 2]
    assert "retrying in 0.5s" in warnings[0].message and "RuntimeError" in warnings[0].message
    assert all("boom" not in e.message for e in warnings)  # the error's own text never goes out


async def test_step_events_wrapper_tags_and_never_nests() -> None:
    bus = FakeBus()
    ctx = step_context(replace(stage_ctx(), events=bus), "outer")
    inner = step_context(ctx, "inner")
    assert isinstance(inner.events, StepEvents) and inner.events.parent is bus
    await inner.events.publish(RunEvent(run_id="r", kind="stage", message="x"))
    await inner.events.publish(RunEvent(run_id="r", kind="stage", step_id="kept", message="y"))
    await inner.events.publish(RunEvent(run_id="r", kind="run_finished"))
    assert [(e.message, e.step_id) for e in bus.events] == [("x", "inner"), ("y", "kept")]


async def test_llm_chunks_report_progress_and_fallbacks() -> None:
    pipe = FakePipeline()
    pipe.fail_on_call = {1}
    bus = FakeBus()
    context = stage_ctx()
    context.events = bus  # type: ignore[assignment]
    llm = LLMConfig(mode=LLMMode.BLIND_REVEAL, providers=["claude"])
    stage = StepLlmStage(pipe, context.settings, llm)  # type: ignore[arg-type]
    await stage.run(step(), ProbeTool(), observations(60), context)
    chunks = [e for e in bus.events if e.kind == "progress" and e.data["task"] == "llm chunks"]
    assert chunks[0].data["total"] == 3 and chunks[-1].data["done"] and chunks[-1].data["current"] == 3
    warnings = [e for e in bus.events if e.kind == "warning"]
    assert len(warnings) == 1 and warnings[0].message.startswith("s[1]: the LLM stages failed (RuntimeError)")
    assert "exploded" not in warnings[0].message


async def test_single_chunk_has_no_chunk_counter() -> None:
    bus = FakeBus()
    context = stage_ctx()
    context.events = bus  # type: ignore[assignment]
    stage = StepLlmStage(FakePipeline(), context.settings, LLMConfig())  # type: ignore[arg-type]
    await stage.run(step(), ProbeTool(), observations(3), context)
    assert not [e for e in bus.events if e.kind == "progress"]
