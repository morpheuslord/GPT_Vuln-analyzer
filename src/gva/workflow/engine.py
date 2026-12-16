"""Runs a workflow: a DAG of tool steps with fan-out, conditions, retries and state.

The engine builds the DAG from ``needs`` (and from ``steps.<id>`` references in expressions),
rejects cycles, runs independent steps concurrently up to ``Workflow.concurrency``, fans out
``for_each`` items, skips steps whose ``when`` is falsy, and applies ``retries``, ``timeout``
and ``continue_on_error``. Every step and every fan-out item passes ``ScopeGuard``.

Stage D runs per fan-out item; the LLM stages run once per step over that step's combined
evidence, chunked by ``batch_hosts``. All steps write into one ledger per run. The run is
recorded in the findings database and diffed per ``report.diff_against``.

Owned by workstream ``w9-workflow``.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from gva.core.results import RunResult
    from gva.core.run import EventBus, Runner
    from gva.settings import Settings
    from gva.workflow.schema import Workflow


class WorkflowEngine:
    """Executes workflows through a ``Runner``. Interfaces (CLI, API, TUI) all use this class."""

    def __init__(self, settings: Settings, runner: Runner) -> None:
        raise NotImplementedError("w9-workflow")

    async def run(
        self,
        workflow: Workflow | Path,
        *,
        inputs: dict[str, Any] | None = None,
        events: EventBus | None = None,
        interactive: bool = False,
        allow_intrusive: bool = False,
        run_id: str | None = None,
    ) -> RunResult:
        """Run a workflow (or the file at a path) and return a ``RunResult`` of kind ``"workflow"``.

        ``inputs`` override the workflow's default inputs. ``run_id`` lets a caller such as
        the API choose the ID before the run starts. A scope violation, cycle or bad
        expression raises ``ConfigError``/``ScopeViolation`` before any step runs; step
        failures without ``continue_on_error`` stop the run and are recorded in
        ``RunResult.errors`` keyed by step ID.
        """
        raise NotImplementedError("w9-workflow")
