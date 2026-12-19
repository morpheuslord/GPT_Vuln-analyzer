"""Runs a workflow: a DAG of tool steps with fan-out, conditions, retries and state.

The engine builds the DAG from ``needs`` (and from ``steps.<id>`` references in expressions),
rejects cycles, runs independent steps concurrently up to ``Workflow.concurrency``, fans out
``for_each`` items, skips steps whose ``when`` is falsy, and applies ``retries``, ``timeout``
and ``continue_on_error``. Every step and every fan-out item passes ``ScopeGuard``.

Stage D runs per fan-out item; the LLM stages run once per step over that step's combined
evidence, chunked by ``batch_hosts``. All steps write into one ledger per run. The run is
recorded in the findings database and diffed per ``report.diff_against``.

A run that fails (a step error without ``continue_on_error``) is reported but never recorded,
and its ingest cursors are dropped, so the next run starts from the same place.

Owned by workstream ``w9-workflow``.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pydantic import SecretStr

from gva.core.findings import Finding, FindingSet, Ledger
from gva.core.results import RunResult
from gva.core.run import RUN_FAILURES, EventBus, RunContext, RunEvent
from gva.core.tool import FileRoot, ToolRegistry
from gva.core.tool import registry as default_registry
from gva.errors import ConfigError, ExitCode, PromptRequired, ScopeViolation, ToolUnavailable
from gva.report import get_writer
from gva.scope import Scope, ScopeGuard
from gva.settings import LLMMode
from gva.store.findings_db import FindingsDB
from gva.workflow.dag import DagPlanner
from gva.workflow.expressions import ExpressionEvaluator
from gva.workflow.llm import StepLlmStage, StepPipeline, UsableProviders
from gva.workflow.schema import Step, Workflow
from gva.workflow.state import StateStore
from gva.workflow.steps import ConcurrencyLimits, StepExecutor, StepResult, TargetChecker, step_context

if TYPE_CHECKING:
    from gva.core.evidence import DeterministicReport
    from gva.core.pipeline import HybridPipeline
    from gva.core.progress import ProgressTask
    from gva.core.results import Diff
    from gva.core.run import Runner
    from gva.core.tool import RawObservation, Tool
    from gva.report.base import ReportWriter
    from gva.settings import Settings

# Errors that mean "fix your input or scope", reported as exit code 2 rather than 3.
USAGE_ERRORS = (ConfigError, ScopeViolation, ToolUnavailable, PromptRequired)
MAX_ERRORS_SHOWN = 5
# Run inputs that are secrets: given to tools that declare them, never shown anywhere else.
SECRET_INPUTS = ("mfa_token",)


@dataclass
class WorkflowOutcome:
    """Everything a caller needs after a run: the result, the diff, the exit code and the files written."""

    result: RunResult
    diff: Diff | None
    exit_code: ExitCode
    steps: dict[str, StepResult]
    report_paths: list[Path] = field(default_factory=list)


@dataclass
class _Prepared:
    workflow: Workflow
    inputs: dict[str, Any]
    guard: ScopeGuard
    planner: DagPlanner
    evaluator: ExpressionEvaluator
    max_hosts: int
    secrets: dict[str, SecretStr] = field(default_factory=dict)

    def redact(self, text: str) -> str:
        """Hide secret values (such as the MFA token) in any text that leaves the engine."""
        for secret in self.secrets.values():
            value = secret.get_secret_value()
            if value:
                text = text.replace(value, "[redacted]")
        return text


class _LazyPipeline:
    """Asks the runner for its pipeline only when a step first needs it.

    ``Runner.pipeline`` builds the model factory on first access; doing that in the engine's
    constructor would make every engine (and a dry run) pay for it, and fail if it cannot be built.
    """

    def __init__(self, source: Callable[[], HybridPipeline]) -> None:
        self._source = source
        self._pipeline: HybridPipeline | None = None

    async def run(
        self, tool: Tool[Any], observations: list[tuple[RawObservation, DeterministicReport]], ctx: RunContext
    ) -> Ledger:
        if self._pipeline is None:
            self._pipeline = self._source()
        return await self._pipeline.run(tool, observations, ctx)


class WorkflowEngine:
    """Executes workflows through a ``Runner``. Interfaces (CLI, API, TUI) all use this class."""

    def __init__(
        self,
        settings: Settings,
        runner: Runner,
        *,
        registry: ToolRegistry | None = None,
        pipeline: StepPipeline | None = None,
        guard_factory: Callable[[Scope, bool], ScopeGuard] = ScopeGuard,
        db_factory: Callable[[Path], FindingsDB] = FindingsDB,
        state_factory: Callable[[Path], StateStore] = StateStore,
        writer_factory: Callable[[str], ReportWriter] = get_writer,
        environ: dict[str, str] | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        usable_providers: UsableProviders | None = None,
        file_root: FileRoot | None = None,
    ) -> None:
        """Keep the runner's tool registry and pipeline; the factories exist so tests can swap collaborators.

        The pipeline is taken from ``runner.pipeline`` lazily, on the first step that needs it.
        A server passes ``file_root`` so steps can only name local files inside it.
        """
        self._settings = settings
        self._runner = runner
        self._registry = registry or getattr(runner, "registry", None) or default_registry
        self._pipeline: StepPipeline = pipeline if pipeline is not None else _LazyPipeline(lambda: runner.pipeline)
        self._guard_factory = guard_factory
        self._db_factory = db_factory
        self._state_factory = state_factory
        self._writer_factory = writer_factory
        self._environ = environ
        self._sleep = sleep
        self._usable = usable_providers or self._usable_providers
        self._file_root = file_root

    def plan(
        self,
        workflow: Workflow | Path,
        *,
        inputs: dict[str, Any] | None = None,
        allow_intrusive: bool = False,
    ) -> list[list[str]]:
        """Check a workflow without running it and return its steps grouped by execution layer."""
        return self._prepare(workflow, inputs, allow_intrusive).planner.layers()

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
        outcome = await self.run_detailed(
            workflow,
            inputs=inputs,
            events=events,
            interactive=interactive,
            allow_intrusive=allow_intrusive,
            run_id=run_id,
        )
        return outcome.result

    async def run_detailed(
        self,
        workflow: Workflow | Path,
        *,
        inputs: dict[str, Any] | None = None,
        events: EventBus | None = None,
        interactive: bool = False,
        allow_intrusive: bool = False,
        run_id: str | None = None,
    ) -> WorkflowOutcome:
        """Like ``run`` but also returns the diff, the exit code, per-step results and written report paths."""
        prep = self._prepare(workflow, inputs, allow_intrusive)
        wf = prep.workflow
        bus = events or EventBus()
        run_id = run_id or uuid.uuid4().hex[:12]
        db_path = wf.state or self._settings.state_path
        db, state = self._db_factory(db_path), self._state_factory(db_path)
        started = datetime.now(UTC)
        ctx = RunContext(
            run_id=run_id,
            settings=self._settings,
            guard=prep.guard,
            llm_mode=wf.llm.mode or self._settings.llm_mode or LLMMode.OFF,
            providers=list(wf.llm.providers if wf.llm.providers is not None else self._settings.providers),
            events=bus,
            interactive=interactive,
        )
        executor = StepExecutor(
            self._registry,
            ctx,
            prep.evaluator,
            ConcurrencyLimits(wf.concurrency, wf.tool_concurrency),
            state=state,
            max_items=prep.max_hosts,
            secrets=prep.secrets,
            sleep=self._sleep,
            file_root=self._file_root,
        )
        stage = StepLlmStage(self._pipeline, self._settings, wf.llm, usable=self._usable)
        await bus.publish(RunEvent(run_id=run_id, kind="run_started", message=wf.name))
        try:
            results, ledgers, fatal, tolerated = await self._schedule(prep, executor, stage, ctx, bus)
            outcome = self._finish(prep, run_id, started, results, ledgers, fatal, tolerated, db, state)
        except BaseException as exc:
            # Interrupted, cancelled or unable to write: nothing of this run may count as read.
            state.discard_cursors()
            if isinstance(exc, Exception):
                # Live viewers (API stream, TUI) wait for run_finished, so they get one even now.
                code = ExitCode.USAGE if isinstance(exc, USAGE_ERRORS) else ExitCode.RUNTIME
                message = prep.redact(f"{type(exc).__name__}: {exc}")
                await bus.publish(RunEvent(run_id=run_id, kind="error", message=message))
                await bus.publish(
                    RunEvent(run_id=run_id, kind="run_finished", data={"exit_code": int(code)}, message=wf.name)
                )
            raise
        await bus.publish(
            RunEvent(run_id=run_id, kind="run_finished", data={"exit_code": int(outcome.exit_code)}, message=wf.name)
        )
        return outcome

    # -- preparation -------------------------------------------------------------------

    def _usable_providers(self, names: list[str]) -> tuple[list[str], dict[str, str]]:
        """Keep the providers that can run (key present, name known), like ``Runner`` does."""
        from gva.llm.providers import ProviderRegistry

        providers = ProviderRegistry(self._settings)
        return providers.usable(providers.normalize(names))

    def _prepare(self, workflow: Workflow | Path, inputs: dict[str, Any] | None, allow_intrusive: bool) -> _Prepared:
        wf = Workflow.from_file(workflow) if isinstance(workflow, Path) else workflow
        supplied = dict(inputs or {})
        secrets: dict[str, SecretStr] = {}
        for name in SECRET_INPUTS:
            value = supplied.pop(name, None)
            if isinstance(value, SecretStr):
                value = value.get_secret_value()
            if value is not None and not isinstance(value, str):
                raise ConfigError(f"workflow input {name!r} must be text")
            if value:
                secrets[name] = SecretStr(value)
        Workflow.check_shape(supplied, "workflow inputs")
        merged = dict(wf.inputs)
        unknown = sorted(set(supplied) - set(wf.inputs))
        if unknown:
            raise ConfigError(f"unknown workflow inputs: {unknown} (declared: {sorted(wf.inputs)})")
        merged.update(supplied)
        evaluator = ExpressionEvaluator(wf.env, self._environ)
        planner = DagPlanner(wf, evaluator)
        planner.layers()
        scope = self._scope_for(wf)
        guard = self._guard_factory(scope, allow_intrusive)
        for tool_name in dict.fromkeys(step.tool for step in wf.steps):
            guard.check_tier(self._registry.get(tool_name).spec.tier)
        prep = _Prepared(wf, merged, guard, planner, evaluator, scope.limits.max_hosts, secrets)
        self._check_static_targets(prep)
        return prep

    def _check_static_targets(self, prep: _Prepared) -> None:
        """Validate and scope-check every step whose inputs are known before the run starts.

        A step with no ``for_each``, no ``when`` and no reference to another step's output gets
        its inputs now, so a bad input or an out-of-scope target stops the run before any tool
        (of this or any other step) has touched anything.
        """
        checker = TargetChecker(prep.guard, file_root=self._file_root)
        context = {"inputs": prep.inputs}
        deps = prep.planner.dependencies()
        for step in prep.workflow.steps:
            if step.for_each is not None or step.when is not None or deps[step.id]:
                continue
            tool = self._registry.get(step.tool)
            inputs = prep.evaluator.evaluate(step.with_, context)
            StepExecutor.attach_secrets(tool, inputs, prep.secrets)
            checker.check(tool, StepExecutor.validate_inputs(tool, inputs), count=False)

    @staticmethod
    def _scope_for(wf: Workflow) -> Scope:
        if isinstance(wf.scope, Scope):
            return wf.scope
        if isinstance(wf.scope, Path):
            return Scope.from_file(wf.scope)
        return Scope.passive_only()

    # -- scheduling --------------------------------------------------------------------

    async def _schedule(
        self, prep: _Prepared, executor: StepExecutor, stage: StepLlmStage, ctx: RunContext, bus: EventBus
    ) -> tuple[dict[str, StepResult], dict[str, Ledger], dict[str, Exception], dict[str, str]]:
        """Start every step whose dependencies are done; after a fatal failure start nothing new."""
        steps = {s.id: s for s in prep.workflow.steps}
        deps = prep.planner.dependencies()
        results: dict[str, StepResult] = {}
        ledgers: dict[str, Ledger] = {}
        fatal: dict[str, Exception] = {}
        tolerated: dict[str, str] = {}
        pending = [s.id for s in prep.workflow.steps]
        running: dict[asyncio.Task[tuple[StepResult, Ledger | None, Exception | None]], str] = {}
        # Run-level progress: steps that are over (done, skipped or failed) out of all of them.
        counter = ctx.progress.task("steps", len(steps), "steps")
        await counter.start()
        try:
            while pending or running:
                self._start_ready(
                    pending, running, results, deps, bool(fatal), steps, prep, executor, stage, ctx, bus, ledgers
                )
                await self._count_steps(counter, results)
                if not running:
                    break
                done, _ = await asyncio.wait(running, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    step_id = running.pop(task)
                    result, ledger, error = task.result()
                    results[step_id] = result
                    if ledger is not None:
                        ledgers[step_id] = ledger
                    if result.status == "failed":
                        fatal[step_id] = error or result.errors[0]
                        message = prep.redact(str(fatal[step_id]))
                        await bus.publish(RunEvent(run_id=ctx.run_id, kind="error", step_id=step_id, message=message))
                    elif error is not None or result.errors:
                        tolerated[step_id] = prep.redact(self._describe([error] if error else result.errors))
                    await self._count_steps(counter, results, f"{step_id}: {result.status}")
            await counter.done(self._tally(results))
        finally:
            for task in running:
                task.cancel()
            await asyncio.gather(*running, return_exceptions=True)
        return results, ledgers, fatal, tolerated

    @classmethod
    async def _count_steps(cls, counter: ProgressTask, results: dict[str, StepResult], item: str | None = None) -> None:
        """Move the run's step counter to the number of steps that are over."""
        if len(results) != counter.current or item is not None:
            await counter.set(len(results), item=item, message=cls._tally(results))

    @staticmethod
    def _tally(results: dict[str, StepResult]) -> str:
        counts = {status: 0 for status in ("ok", "skipped", "failed")}
        for result in results.values():
            counts[result.status] += 1
        return f"{counts['ok']} done, {counts['skipped']} skipped, {counts['failed']} failed"

    def _start_ready(
        self,
        pending: list[str],
        running: dict[Any, str],
        results: dict[str, StepResult],
        deps: dict[str, set[str]],
        stopping: bool,
        steps: dict[str, Step],
        prep: _Prepared,
        executor: StepExecutor,
        stage: StepLlmStage,
        ctx: RunContext,
        bus: EventBus,
        ledgers: dict[str, Ledger],
    ) -> None:
        if stopping:
            for step_id in pending:
                results[step_id] = StepResult(step_id, "skipped", skipped_reason="the run stopped after a failure")
            pending.clear()
            return
        changed = True
        while changed:  # a skipped step can unlock the skipping of its dependents straight away
            changed = False
            for step_id in list(pending):
                if not deps[step_id] <= results.keys():
                    continue
                pending.remove(step_id)
                changed = True
                blocker = next((d for d in sorted(deps[step_id]) if results[d].status != "ok"), None)
                if blocker is not None:
                    reason = f"dependency {blocker!r} was {results[blocker].status}"
                    results[step_id] = StepResult(step_id, "skipped", skipped_reason=reason)
                    continue
                task = asyncio.create_task(
                    self._run_step(steps[step_id], prep, executor, stage, ctx, bus, dict(results), dict(ledgers))
                )
                running[task] = step_id

    async def _run_step(
        self,
        step: Step,
        prep: _Prepared,
        executor: StepExecutor,
        stage: StepLlmStage,
        ctx: RunContext,
        bus: EventBus,
        done: dict[str, StepResult],
        ledgers: dict[str, Ledger],
    ) -> tuple[StepResult, Ledger | None, Exception | None]:
        """One step: execute it, then run its LLM stages over everything it observed."""
        await bus.publish(RunEvent(run_id=ctx.run_id, kind="step_started", step_id=step.id, message=step.tool))
        # Only the steps this one depends on are visible, so what a step reads never depends on timing.
        ancestors = prep.planner.ancestors(step.id)
        context = {
            "inputs": prep.inputs,
            "steps": {sid: {"output": r.output} for sid, r in done.items() if r.status == "ok" and sid in ancestors},
        }
        try:
            result = await executor.execute(step, context, self._upstream_findings(step, prep, ledgers))
        except RUN_FAILURES as exc:
            failed = StepResult(step.id, "ok" if step.continue_on_error else "failed")
            return failed, None, exc
        if result.status == "skipped":
            return result, None, None
        ledger = None
        if result.tool is not None and result.status == "ok":
            try:
                # The LLM stages' events carry this step's ID, like the tool's own.
                ledger = await stage.run(step, result.tool, result.observations, step_context(ctx, step.id))
            except RUN_FAILURES as exc:
                # The deterministic findings of this step are lost, so this is never tolerated.
                return StepResult(step.id, "failed", output=result.output, items=result.items), None, exc
        return result, ledger, None

    def _upstream_findings(self, step: Step, prep: _Prepared, ledgers: dict[str, Ledger]) -> FindingSet | None:
        """Findings from the steps this one depends on, for tools that consume findings (score, correlate)."""
        if not self._registry.get(step.tool).spec.consumes_findings:
            return None
        found = [f for sid in sorted(prep.planner.ancestors(step.id)) if sid in ledgers for f in ledgers[sid].findings]
        return FindingSet(findings=found)

    # -- finishing ---------------------------------------------------------------------

    def _finish(
        self,
        prep: _Prepared,
        run_id: str,
        started: datetime,
        results: dict[str, StepResult],
        ledgers: dict[str, Ledger],
        fatal: dict[str, Exception],
        tolerated: dict[str, str],
        db: FindingsDB,
        state: StateStore,
    ) -> WorkflowOutcome:
        wf = prep.workflow
        order = [s.id for s in wf.steps]
        errors = {sid: prep.redact(self._describe([exc])) for sid, exc in fatal.items()} | tolerated
        result = RunResult(
            run_id=run_id,
            kind="workflow",
            name=wf.name,
            started=started,
            finished=datetime.now(UTC),
            ledger=self._merge(run_id, [ledgers[s] for s in order if s in ledgers], prep),
            reports=[rep for s in order if s in results for _, rep in results[s].observations],
            errors=errors,
        )
        diff = self._diff(wf, result, db)
        paths = [
            self._writer_factory(fmt).write(result, diff, wf.report.out_dir) for fmt in dict.fromkeys(wf.report.formats)
        ]
        if fatal:
            state.discard_cursors()
        else:
            db.record(result)
            state.commit_cursors()
        return WorkflowOutcome(result, diff, self._exit_code(wf, result, diff, fatal, order), results, paths)

    @staticmethod
    def _diff(wf: Workflow, result: RunResult, db: FindingsDB) -> Diff | None:
        against = wf.report.diff_against
        if against is None:
            return None
        previous = db.last_run_id(wf.name) if against == "last_run" else against
        return db.diff(result, previous)

    @staticmethod
    def _exit_code(
        wf: Workflow, result: RunResult, diff: Diff | None, fatal: dict[str, Exception], order: list[str]
    ) -> ExitCode:
        if fatal:
            first = fatal[next(s for s in order if s in fatal)]
            return ExitCode.USAGE if isinstance(first, USAGE_ERRORS) else ExitCode.RUNTIME
        threshold = wf.report.fail_on
        if threshold is None:
            return ExitCode.OK
        # With no diff every finding counts; with one, only the findings that are new since the last run.
        pool = result.ledger.findings if diff is None else diff.new
        gated = result.ledger.model_copy(update={"findings": pool}).gating(threshold, wf.report.fail_on_conflict)
        return ExitCode.FINDINGS if gated else ExitCode.OK

    @staticmethod
    def _merge(run_id: str, ledgers: list[Ledger], prep: _Prepared) -> Ledger:
        """One ledger for the run, one entry per fingerprint.

        When two steps report the same fingerprint, a gating state beats a non-gating one and
        then the higher severity wins, so merging can never hide a deterministic finding.
        """
        findings: dict[str, Finding] = {}
        hypotheses: dict[str, Finding] = {}
        errors: dict[str, str] = {}

        def rank(item: Finding) -> tuple[bool, int]:
            return item.state.gates, int(item.severity)

        for ledger in ledgers:
            for bucket, items in ((findings, ledger.findings), (hypotheses, ledger.hypotheses)):
                for item in items:
                    seen = bucket.get(item.fingerprint)
                    if seen is None or rank(item) > rank(seen):
                        bucket[item.fingerprint] = item
            errors.update({key: prep.redact(value) for key, value in ledger.errors.items()})
        return Ledger(
            run_id=run_id, findings=list(findings.values()), hypotheses=list(hypotheses.values()), errors=errors
        )

    @staticmethod
    def _describe(errors: Sequence[Exception | None]) -> str:
        shown = [f"{type(e).__name__}: {e}" for e in errors[:MAX_ERRORS_SHOWN] if e is not None]
        extra = len(errors) - MAX_ERRORS_SHOWN
        return "; ".join(shown) + (f"; and {extra} more" if extra > 0 else "")
