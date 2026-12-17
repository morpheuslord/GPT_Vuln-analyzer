from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from gva.core.run import RunContext
from gva.settings import LLMMode, Settings
from gva.workflow.engine import WorkflowEngine
from gva.workflow.expressions import ExpressionEvaluator
from gva.workflow.schema import Workflow
from tests.workflow.fakes import (
    FakeBus,
    FakeFindingsDB,
    FakeGuard,
    FakePipeline,
    FakeRegistry,
    FakeWriter,
    fake_runner,
    reset_fakes,
)


@pytest.fixture(autouse=True)
def fresh_fakes() -> None:
    reset_fakes()


@dataclass
class Rig:
    """A workflow engine wired to fakes, plus handles to inspect them afterwards."""

    tmp: Path
    registry: FakeRegistry = field(default_factory=FakeRegistry)
    pipeline: FakePipeline = field(default_factory=FakePipeline)
    bus: FakeBus = field(default_factory=FakeBus)
    dbs: dict[Path, FakeFindingsDB] = field(default_factory=dict)
    guards: list[FakeGuard] = field(default_factory=list)
    allowed: set[str] | None = None

    def guard_factory(self, scope: Any, allow_intrusive: bool = False) -> FakeGuard:
        guard = FakeGuard(scope, allow_intrusive, self.allowed)
        self.guards.append(guard)
        return guard

    def engine(self) -> WorkflowEngine:
        from gva.workflow.state import StateStore

        return WorkflowEngine(
            Settings(),
            fake_runner(self.registry, self.pipeline),
            guard_factory=self.guard_factory,
            db_factory=FakeFindingsDB.factory(self.dbs),
            state_factory=StateStore,
            writer_factory=FakeWriter,
            environ={"GVA_ENV": "ci", "SECRET": "nope"},
            sleep=self._no_sleep,
            usable_providers=self.usable,
        )

    @staticmethod
    def usable(names: list[str]) -> tuple[list[str], dict[str, str]]:
        """Every provider except one called ``dead`` counts as usable; no keys are looked at."""
        return [n for n in names if n != "dead"], {n: "no API key" for n in names if n == "dead"}

    @staticmethod
    async def _no_sleep(seconds: float) -> None:
        return None

    def workflow(self, steps: list[dict[str, Any]], **extra: Any) -> Workflow:
        doc: dict[str, Any] = {
            "version": 1,
            "name": "wf",
            "steps": steps,
            "state": str(self.tmp / "state.db"),
            "report": {"formats": ["json"], "out_dir": str(self.tmp / "out"), "diff_against": "last_run"},
        }
        report = extra.pop("report", None)
        if report:
            doc["report"] = {**doc["report"], **report}
        doc.update(extra)
        return Workflow.model_validate(doc)


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    return Rig(tmp_path)


@pytest.fixture
def make_context() -> Any:
    """Build a RunContext for step-level tests."""

    def build(guard: FakeGuard | None = None, bus: FakeBus | None = None) -> RunContext:
        return RunContext(
            run_id="r1",
            settings=Settings(),
            guard=guard or FakeGuard(None),  # type: ignore[arg-type]
            llm_mode=LLMMode.OFF,
            providers=[],
            events=bus or FakeBus(),  # type: ignore[arg-type]
        )

    return build


@pytest.fixture
def evaluator() -> ExpressionEvaluator:
    return ExpressionEvaluator()
