from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from gva.errors import ConfigError
from gva.workflow.expressions import ExpressionEvaluator
from gva.workflow.schema import Step
from gva.workflow.state import StateStore
from gva.workflow.steps import ConcurrencyLimits, StepExecutor
from tests.workflow.fakes import FakeGuard, FakeRegistry, IngestTool

URI = "s3://bucket/cloudtrail/"


def executor(make_context: Any, state: StateStore) -> StepExecutor:
    return StepExecutor(
        FakeRegistry(), make_context(FakeGuard(None)), ExpressionEvaluator(), ConcurrencyLimits(4), state=state
    )


def ingest(uri: str = URI, **extra: Any) -> Step:
    return Step.model_validate({"id": "i", "tool": "ingest", "with": {"uri": uri}, **extra})


async def test_first_run_has_no_cursor_second_run_gets_committed_one(make_context: Any, tmp_path: Path) -> None:
    state = StateStore(tmp_path / "s.db")
    first = await executor(make_context, state).execute(ingest(), {})
    assert first.output["seen_cursor"] is None
    state.commit_cursors()
    second = await executor(make_context, StateStore(tmp_path / "s.db")).execute(ingest(), {})
    assert second.output["seen_cursor"] == "cursor-2"


async def test_staged_cursor_is_not_visible_until_commit(make_context: Any, tmp_path: Path) -> None:
    state = StateStore(tmp_path / "s.db")
    await executor(make_context, state).execute(ingest(), {})
    assert StateStore(tmp_path / "s.db").get_cursor(URI) is None


async def test_failed_step_stages_nothing(make_context: Any, tmp_path: Path) -> None:
    state = StateStore(tmp_path / "s.db")
    res = await executor(make_context, state).execute(ingest(**{"with": {"nope": 1}}), {})
    assert res.status == "failed"
    state.commit_cursors()
    assert state.get_cursor(URI) is None


async def test_sources_have_independent_cursors(make_context: Any, tmp_path: Path) -> None:
    state = StateStore(tmp_path / "s.db")
    ex = executor(make_context, state)
    await ex.execute(ingest("s3://a/"), {})
    IngestTool.next_cursor = "other"
    await ex.execute(ingest("s3://b/"), {})
    state.commit_cursors()
    assert (state.get_cursor("s3://a/"), state.get_cursor("s3://b/")) == ("cursor-2", "other")


async def test_explicit_cursor_in_workflow_wins(make_context: Any, tmp_path: Path) -> None:
    state = StateStore(tmp_path / "s.db")
    state.stage_cursor(URI, "saved")
    state.commit_cursors()
    res = await executor(make_context, state).execute(ingest(**{"with": {"uri": URI, "cursor": "pinned"}}), {})
    assert res.output["seen_cursor"] == "pinned"


@pytest.mark.parametrize("hostile", [12345, "x" * 5000, ""])
async def test_hostile_next_cursor_fails_the_step(make_context: Any, tmp_path: Path, hostile: Any) -> None:
    IngestTool.next_cursor = hostile
    state = StateStore(tmp_path / "s.db")
    res = await executor(make_context, state).execute(ingest(), {})
    assert res.status == "failed" and isinstance(res.errors[0], ConfigError)
    state.commit_cursors()
    assert state.get_cursor(URI) is None
