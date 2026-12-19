"""The root ``gva`` command.

Sub-commands from other workstreams arrive through the ``gva.cli`` entry-point group. Each
entry point names either a ``typer.Typer`` (added with ``app.add_typer(obj, name=<entry point
name>)``) or a ``register(app: typer.Typer) -> None`` function that adds its own commands.
A sub-app that fails to import is logged as a warning; the rest of the CLI still works.

Exit codes: 0 no new findings at or above ``--fail-on``; 1 new findings at or above it;
2 usage, config, scope or missing-input errors; 3 runtime failures.

Owned by Foundation Task 12.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
import types
from datetime import UTC, datetime
from importlib.metadata import entry_points
from pathlib import Path, PurePath
from typing import Annotated, Any, Union, get_args, get_origin

import typer
from pydantic import BaseModel, SecretStr, ValidationError
from typer.core import TyperGroup

from gva import __version__
from gva.core.findings import FindingSet, Ledger, ReconciliationState, Severity
from gva.core.results import Diff, RunResult
from gva.core.run import RUN_FAILURES, EventBus, Runner
from gva.core.tool import ToolSpec, registry
from gva.errors import (
    RECOVERABLE_ERRORS,
    ConfigError,
    ExitCode,
    GVAError,
    PromptRequired,
    ScopeViolation,
    ToolUnavailable,
)
from gva.interfaces.cli import serve
from gva.interfaces.cli.console import Console
from gva.interfaces.cli.coverage import CoverageOption, CoveragePrinter
from gva.interfaces.cli.progress import ProgressOption, ProgressPrinter, VerboseOption
from gva.report import get_writer
from gva.scope import SafetyTier, Scope, ScopeGuard, Target
from gva.settings import LLMMode, ProgressMode, Settings, load_settings
from gva.store.findings_db import FindingsDB

log = logging.getLogger(__name__)


class GVAGroup(TyperGroup):
    """The root command group. Turns GVA's own errors into a message and an exit code.

    Doing this in the group (not only in ``main``) keeps the mapping the same when the app is
    driven by a test runner or embedded elsewhere.
    """

    USAGE_ERRORS = (ConfigError, ScopeViolation, ToolUnavailable, PromptRequired)

    # typer's own control flow: exits, Ctrl-C prompts and usage errors such as a bad option value.
    # These must reach typer untouched so it prints its usage message and picks the exit code.
    # typer 0.29 and later ship their own copy of click, where every usage error derives from
    # TyperException; older typer re-exports click's classes, whose usage errors share the base
    # class of typer.BadParameter. Taking the base from typer itself works with both.
    CONTROL_FLOW: tuple[type[BaseException], ...] = (
        typer.Exit,
        typer.Abort,
        getattr(typer, "TyperException", typer.BadParameter.__mro__[2]),
    )

    # The context class lives in typer's private copy of click on newer releases and in click on
    # older ones, so the parameter is left untyped rather than tied to either.
    def invoke(self, ctx: Any) -> Any:
        try:
            return super().invoke(ctx)
        except RUN_FAILURES as exc:  # anything unexpected is a runtime failure, never exit 1 (findings)
            if isinstance(exc, self.CONTROL_FLOW):
                raise
            if isinstance(exc, GVAError):
                Console().error(str(exc))
                if isinstance(exc, ToolUnavailable) and exc.install_hint:
                    Console().error(exc.install_hint)
                code = ExitCode.USAGE if isinstance(exc, self.USAGE_ERRORS) else ExitCode.RUNTIME
            else:
                Console().error(f"unexpected {exc.__class__.__name__}: {exc}")
                code = ExitCode.RUNTIME
        ctx.exit(int(code))
        return None


app = typer.Typer(
    name="gva",
    help="Hybrid deterministic and LLM security triage.",
    no_args_is_help=True,
    rich_markup_mode=None,
    cls=GVAGroup,
)
scope_app = typer.Typer(help="Check targets against a scope file.", no_args_is_help=True)
findings_app = typer.Typer(help="Look at recorded findings.", no_args_is_help=True)
app.add_typer(scope_app, name="scope")
app.add_typer(findings_app, name="findings")


def _parse_severity(name: str) -> Severity:
    try:
        return Severity.parse(name)
    except ValueError as exc:
        raise ConfigError(str(exc)) from None


def _stored_result(db: FindingsDB, run_id: str) -> RunResult:
    """Rebuild a run from what the findings database kept (findings only).

    The store has no lookup of a run's name, so it is taken from the findings' tool field.
    """
    loaded = db.load(run_id)
    if not loaded:
        raise ConfigError(f"no findings recorded for run {run_id!r}")
    now = datetime.now(UTC)
    return RunResult(
        run_id=run_id,
        kind="tool",
        name=loaded[0].tool,
        started=now,
        finished=now,
        ledger=Ledger(run_id=run_id, findings=loaded, hypotheses=[], errors={}),
        reports=[],
        errors={},
    )


def _split_providers(providers: str | None) -> list[str] | None:
    """``"openai, claude"`` -> ``["openai", "claude"]``; ``None`` stays ``None`` (use settings)."""
    if providers is None:
        return None
    return [name.strip() for name in providers.split(",") if name.strip()]


class ScanRun:
    """One ``gva scan`` invocation: checks the request, runs the tool, records and reports it."""

    def __init__(self, console: Console, tool_name: str, state: Path | None) -> None:
        self.console = console
        self.tool_name = tool_name
        self.settings = load_settings()
        self.state = state or self.settings.state_path
        self.db: FindingsDB | None = None
        self.inputs: dict[str, Any] = {}
        self.findings_input: FindingSet | None = None
        self.guard: ScopeGuard | None = None
        self.threshold: Severity | None = None
        # Live progress on stderr; off unless the command sets one up.
        self.printer: ProgressPrinter = ProgressPrinter(ProgressMode.OFF)
        # The "What was analysed" block after the findings; settings decide unless a command asks.
        self.coverage: CoveragePrinter = CoveragePrinter.from_settings(self.settings)

    def show_progress(self, mode: ProgressMode | None, verbose: bool, quiet: bool, no_color: bool) -> ProgressPrinter:
        """Pick how live progress is shown: flags first, then ``[settings.progress]``."""
        self.printer = ProgressPrinter.from_settings(
            self.settings, mode=mode, verbose=verbose, quiet=quiet, no_color=no_color
        )
        return self.printer

    def show_coverage(self, flag: bool | None, verbose: bool, quiet: bool) -> CoveragePrinter:
        """Pick whether "What was analysed" is printed: ``--coverage/--no-coverage`` first, then settings."""
        self.coverage = CoveragePrinter.from_settings(self.settings, flag=flag, verbose=verbose, quiet=quiet)
        return self.coverage

    def prepare(
        self,
        pairs: list[str],
        target: str | None,
        findings: Path | None,
        scope: Path | None,
        allow_intrusive: bool,
        formats: list[str],
        fail_on: str | None,
        run_id: str | None = None,
        cves: list[str] | None = None,
    ) -> None:
        """Validate everything that can be checked before any tool touches a target."""
        spec = registry.get(self.tool_name).spec
        self.inputs = self._parse_pairs(pairs)
        if target is not None:
            self.inputs[self._primary_field(spec.input_model)] = target
        if findings is not None:
            if not spec.consumes_findings:
                raise ConfigError(f"tool {spec.name!r} does not take --findings")
            self.findings_input = self._read_findings(findings)
        if run_id is not None:
            if findings is not None:
                raise ConfigError("use --findings or --run, not both")
            if not spec.consumes_findings:
                raise ConfigError(f"tool {spec.name!r} does not take --run")
            self.findings_input = self._stored_findings(run_id)
        if cves:
            if "cves" not in spec.input_model.model_fields:
                raise ConfigError(f"tool {spec.name!r} does not take --cve")
            if "cves" in self.inputs:
                raise ConfigError("--cve and --target or --input cves=... both set 'cves'")
            self.inputs["cves"] = [part.strip() for value in cves for part in value.split(",") if part.strip()]
        self.inputs = self._coerce_lists(spec.input_model, self.inputs)
        for fmt in formats:
            get_writer(fmt)
        if fail_on is not None:
            self.threshold = _parse_severity(fail_on)
        targets = self._split_target(target)
        if (
            targets
            and spec.tier is SafetyTier.PASSIVE
            and (self._local_primary(spec) or not all(Target.is_network_target(one) for one in targets))
        ):
            # A passive tool's primary input may be a file or a token rather than a host; such a
            # value contacts nothing, needs no scope and must not be echoed in a scope error.
            targets = []
        if scope is not None:
            chosen = Scope.from_file(scope)
        elif len(targets) > 1:
            raise ConfigError("several comma-separated targets need a --scope file that allows them")
        elif targets:
            chosen = Scope.single_target(targets[0])
        else:
            chosen = Scope.passive_only()
        self.guard = ScopeGuard(chosen, allow_intrusive_flag=allow_intrusive)
        for one in targets:
            self.guard.check_target(one)

    @staticmethod
    def _is_list_field(annotation: Any) -> bool:
        """True for ``list[...]`` fields, also when optional (``list[str] | None``)."""
        if get_origin(annotation) is list:
            return True
        if get_origin(annotation) in (Union, types.UnionType):
            return any(get_origin(arg) is list for arg in get_args(annotation))
        return False

    def _split_target(self, target: str | None) -> list[str]:
        """The target(s) to check against scope: a list-typed primary field takes comma-separated values."""
        if target is None:
            return []
        spec = registry.get(self.tool_name).spec
        name = self._primary_name(spec.input_model)
        value = self.inputs.get(name) if name is not None else None
        if isinstance(value, list) and all(isinstance(item, str) for item in value):
            return list(value)
        return [target]

    @staticmethod
    def _primary_name(model: type[BaseModel]) -> str | None:
        for name, field in model.model_fields.items():
            extra = field.json_schema_extra
            if isinstance(extra, dict) and extra.get("primary"):
                return name
        return None

    @classmethod
    def _coerce_lists(cls, model: type[BaseModel], inputs: dict[str, Any]) -> dict[str, Any]:
        """Turn a text value for a list field into a list.

        ``KEY=[...]`` is read as JSON; anything else is split on commas, so
        ``--target 192.0.2.1,192.0.2.2`` or ``-i paths=a.conf,b.conf`` work for list inputs.
        """
        try:
            model.model_validate(inputs)
            return inputs
        except ValidationError as exc:
            # Only fields the model itself refused as "not a list"; a field with its own
            # splitting validator (config's ``paths`` takes ``a:b``) is left alone.
            refused = {err["loc"][0] for err in exc.errors() if err["type"] == "list_type" and len(err["loc"]) == 1}
        coerced = dict(inputs)
        for name, value in inputs.items():
            field = model.model_fields.get(name)
            if name not in refused or field is None or not isinstance(value, str):
                continue
            if not cls._is_list_field(field.annotation):
                continue
            text = value.strip()
            if text.startswith("["):
                try:
                    coerced[name] = json.loads(text)
                except ValueError:
                    raise ConfigError(f"--input {name}=... starts with '[' but is not a JSON list") from None
                continue
            coerced[name] = [part.strip() for part in text.split(",") if part.strip()]
        return coerced

    @staticmethod
    def _parse_pairs(pairs: list[str]) -> dict[str, Any]:
        parsed: dict[str, Any] = {}
        for pair in pairs:
            key, sep, value = pair.partition("=")
            key = key.strip()
            if not sep or not key:
                raise ConfigError(f"--input expects KEY=VALUE, got {pair!r}")
            if key in parsed:
                raise ConfigError(f"--input {key!r} given more than once")
            parsed[key] = value
        return parsed

    def _local_primary(self, spec: ToolSpec) -> bool:
        """True for a passive tool whose primary input is a path or a secret rather than a network target."""
        if spec.tier != SafetyTier.PASSIVE:
            return False
        for field in spec.input_model.model_fields.values():
            extra = field.json_schema_extra
            if isinstance(extra, dict) and extra.get("primary"):
                kinds = {field.annotation, *get_args(field.annotation)}
                return any(isinstance(k, type) and issubclass(k, (PurePath, SecretStr)) for k in kinds)
        return False

    def _primary_field(self, model: type[BaseModel]) -> str:
        """The input field marked ``primary``; ``--target`` fills it."""
        for name, field in model.model_fields.items():
            extra = field.json_schema_extra
            if isinstance(extra, dict) and extra.get("primary"):
                if name in self.inputs:
                    raise ConfigError(f"--target and --input {name}=... both set {name!r}")
                return name
        raise ConfigError(f"tool {self.tool_name!r} has no primary input; use --input KEY=VALUE")

    @staticmethod
    def _read_findings(path: Path) -> FindingSet:
        try:
            return FindingSet.model_validate_json(path.read_text(encoding="utf-8"))
        except (OSError, ValidationError, ValueError) as exc:
            raise ConfigError(f"cannot read findings file {path}: {exc.__class__.__name__}") from None

    def _stored_findings(self, run_id: str) -> FindingSet:
        """The findings recorded for an earlier run (``--run``). An unknown run is an error."""
        if not self.state.is_file():
            raise ConfigError(f"no findings database at {self.state}; run a scan first")
        db = FindingsDB(self.state)
        if db.run_name(run_id) is None:
            raise ConfigError(f"no run {run_id!r} in {self.state}")
        return FindingSet(findings=db.load(run_id))

    def execute(self, llm_mode: LLMMode | None, providers: list[str] | None) -> RunResult:
        """Run the tool. Prompts are allowed only when a person is at the keyboard."""
        if self.guard is None:
            raise ConfigError("prepare() must run before execute()")
        runner = build_runner(self.settings)
        bus = EventBus()
        with self.printer.watch(bus):
            return asyncio.run(
                runner.run_tool(
                    self.tool_name,
                    self.inputs,
                    self.guard,
                    providers=providers,
                    llm_mode=llm_mode,
                    findings_input=self.findings_input,
                    interactive=sys.stdin.isatty(),
                    events=bus,
                )
            )

    def record(self, result: RunResult) -> Diff:
        """Diff against the last run of this tool, then store this one."""
        self.db = FindingsDB(self.state)
        diff = self.db.diff(result, self.db.last_run_id(result.name))
        self.db.record(result)
        return diff

    def report(self, result: RunResult, diff: Diff, formats: list[str], out_dir: Path) -> None:
        """Print any provider errors, the findings (no empty table) and what was analysed, then
        write each requested report."""
        for name, reason in {**result.errors, **result.ledger.errors}.items():
            self.console.error(f"{name}: {reason}")
        if result.ledger.findings:
            self.console.finding_table(result.ledger.findings)
        self.coverage.print(self.console, result)
        self.console.message(f"run {result.run_id}: {len(result.ledger.findings)} findings, {len(diff.new)} new")
        # Each writer follows [settings.coverage].in_reports for the "What was analysed" section.
        for fmt in formats:
            self.console.message(f"wrote {get_writer(fmt).write(result, diff, out_dir)}")

    def exit_code(self, result: RunResult, diff: Diff, include_conflict: bool) -> ExitCode:
        """``FINDINGS`` when a *new* finding passes the gate, else ``OK``."""
        if self.threshold is None:
            return ExitCode.OK
        fresh = {finding.fingerprint for finding in diff.new}
        gating = result.ledger.gating(self.threshold, include_conflict)
        return ExitCode.FINDINGS if any(f.fingerprint in fresh for f in gating) else ExitCode.OK


def build_runner(settings: Settings) -> Runner:
    """The ``Runner`` every CLI command uses. Tests monkeypatch this to inject stub models."""
    return Runner(settings, registry)


def main() -> None:
    """Console-script entry point.

    Loads ``gva.cli`` entry points (warning on any that fail), runs ``app``, and maps errors
    to exit codes: ``ConfigError``, ``ScopeViolation``, ``ToolUnavailable`` and
    ``PromptRequired`` -> ``USAGE``; any other ``GVAError`` -> ``RUNTIME``.
    """
    registry.load_entry_points()
    for entry in entry_points(group="gva.cli"):
        try:
            plugin = entry.load()
        except RECOVERABLE_ERRORS as exc:  # a broken plugin must not take the whole CLI down
            log.warning("CLI sub-command %r failed to load: %s", entry.name, exc)
            continue
        if isinstance(plugin, typer.Typer):
            app.add_typer(plugin, name=entry.name)
        else:
            plugin(app)
    app()


def _show_version(value: bool) -> None:
    """Eager ``--version`` handler: prints and exits before a sub-command is required."""
    if value:
        typer.echo(f"gva {__version__}")
        raise typer.Exit(int(ExitCode.OK))


@app.callback()
def root(
    version: Annotated[
        bool, typer.Option("--version", help="Show the version and exit.", callback=_show_version, is_eager=True)
    ] = False,
) -> None:
    """Hybrid deterministic and LLM security triage."""
    del version  # Typer fills the option; its eager callback has already acted on it


@app.command("tools")
def tools_command() -> None:
    """List every tool with its safety tier and whether it can run here."""
    console = Console()
    status = registry.status()
    for name in registry.names():
        try:
            tier = registry.get(name).spec.tier.value
        except ToolUnavailable:
            tier = "unknown"
        state = status.get(name, "unknown")
        console.message(f"{name:<14} {tier:<12} {'ok' if state == 'ok' else 'unavailable: ' + state}")


@app.command("scan")
def scan_command(
    tool: Annotated[str, typer.Argument(help="Tool name, as listed by `gva tools`.")],
    inputs: Annotated[
        list[str] | None, typer.Option("--input", "-i", help="Tool input as KEY=VALUE; repeatable.")
    ] = None,
    target: Annotated[str | None, typer.Option("--target", help="Value for the tool's primary input.")] = None,
    findings: Annotated[
        Path | None, typer.Option("--findings", help="Findings JSON for tools that consume findings.")
    ] = None,
    run_id: Annotated[str | None, typer.Option("--run", help="Use the findings recorded for this run ID.")] = None,
    cves: Annotated[list[str] | None, typer.Option("--cve", help="CVE ID to score; repeatable.")] = None,
    scope: Annotated[Path | None, typer.Option("--scope", help="Scope YAML file.")] = None,
    allow_intrusive: Annotated[bool, typer.Option("--allow-intrusive", help="Permit intrusive tiers.")] = False,
    llm_mode: Annotated[LLMMode | None, typer.Option("--llm-mode", help="blind-reveal, seeded or off.")] = None,
    providers: Annotated[str | None, typer.Option("--providers", help="Comma-separated providers or 'all'.")] = None,
    output: Annotated[
        list[str] | None, typer.Option("--output", "-o", help="Report format (json, sarif, markdown/md, html).")
    ] = None,
    out_dir: Annotated[Path, typer.Option("--out-dir", help="Where reports are written.")] = Path("gva-report"),
    fail_on: Annotated[str | None, typer.Option("--fail-on", help="Exit 1 on new findings at or above this.")] = None,
    fail_on_conflict: Annotated[bool, typer.Option("--fail-on-conflict", help="CONFLICT findings also gate.")] = False,
    state: Annotated[Path | None, typer.Option("--state", help="Findings database (default: settings).")] = None,
    no_color: Annotated[bool, typer.Option("--no-color", help="Plain output.")] = False,
    quiet: Annotated[bool, typer.Option("--quiet", help="Only errors.")] = False,
    progress: ProgressOption = None,
    verbose: VerboseOption = False,
    coverage: CoverageOption = None,
) -> None:
    """Run one tool and report its findings.

    ``--target`` fills the input field marked ``primary`` and, without ``--scope``, builds
    ``Scope.single_target``; for a passive tool whose primary input is a file or a token it is
    only that input, never a scope. The run is recorded in the findings database; the exit code is
    ``FINDINGS`` when new findings (diffed against the last run of this tool) pass the gate.
    Prompts happen only when stdin is a TTY.
    """
    console = Console(no_color=no_color, quiet=quiet)
    run = ScanRun(console, tool, state)
    run.show_progress(progress, verbose, quiet, no_color)
    run.show_coverage(coverage, verbose, quiet)
    run.prepare(
        inputs or [], target, findings, scope, allow_intrusive, output or [], fail_on, run_id=run_id, cves=cves or []
    )
    result = run.execute(llm_mode, _split_providers(providers))
    diff = run.record(result)
    run.report(result, diff, output or [], out_dir)
    raise typer.Exit(int(run.exit_code(result, diff, fail_on_conflict)))


@scope_app.command("check")
def scope_check_command(
    target: Annotated[str, typer.Argument(help="IP, CIDR, domain or URL to check.")],
    scope: Annotated[Path, typer.Option("--scope", help="Scope YAML file.")],
) -> None:
    """Say whether a target is in scope, and which rule decided."""
    guard = ScopeGuard(Scope.from_file(scope))
    parsed = guard.check_target(target)
    Console().message(f"in scope: {parsed.kind} {parsed.value}")


@findings_app.command("diff")
def findings_diff_command(
    run: Annotated[str, typer.Option("--run", help="Run ID to compare with the run before it.")],
    state: Annotated[Path | None, typer.Option("--state", help="Findings database (default: settings).")] = None,
) -> None:
    """Show new, unchanged and resolved findings for a run."""
    console = Console()
    db = FindingsDB(state or load_settings().state_path)
    stored = _stored_result(db, run)
    diff = db.diff(stored, db.last_run_id(stored.name, before=run))
    for label, group in (("new", diff.new), ("unchanged", diff.unchanged), ("resolved", diff.resolved)):
        console.message(f"{label}: {len(group)}")
        if group:
            console.finding_table(group)


@findings_app.command("list")
def findings_list_command(
    run: Annotated[str, typer.Option("--run", help="Run ID to list.")],
    status: Annotated[
        ReconciliationState | None, typer.Option("--status", help="Only findings in this reconciliation state.")
    ] = None,
    min_severity: Annotated[str | None, typer.Option("--min-severity", help="Only findings at or above this.")] = None,
    state: Annotated[Path | None, typer.Option("--state", help="Findings database (default: settings).")] = None,
) -> None:
    """List the findings recorded for a run."""
    console = Console()
    db = FindingsDB(state or load_settings().state_path)
    shown = _stored_result(db, run).ledger.findings
    if status is not None:
        shown = [f for f in shown if f.state is status]
    if min_severity is not None:
        shown = [f for f in shown if f.severity >= _parse_severity(min_severity)]
    console.message(f"{len(shown)} findings")
    if shown:
        console.finding_table(shown)


@app.command("report")
def report_command(
    run: Annotated[str, typer.Option("--run", help="Run ID to render.")],
    output: Annotated[
        list[str] | None, typer.Option("--output", "-o", help="Report format (json, sarif, markdown/md, html).")
    ] = None,
    out_dir: Annotated[Path, typer.Option("--out-dir", help="Where reports are written.")] = Path("gva-report"),
    state: Annotated[Path | None, typer.Option("--state", help="Findings database (default: settings).")] = None,
) -> None:
    """Render a stored run again in one or more report formats."""
    console = Console()
    writers = [get_writer(fmt) for fmt in (output or ["json"])]
    db = FindingsDB(state or load_settings().state_path)
    stored = _stored_result(db, run)
    diff = db.diff(stored, db.last_run_id(stored.name, before=run))
    for writer in writers:
        console.message(f"wrote {writer.write(stored, diff, out_dir)}")


serve.register(app)
