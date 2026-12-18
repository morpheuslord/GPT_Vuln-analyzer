"""``gva run WORKFLOW.yaml``: run a workflow file and gate on new findings.

A thin command over ``WorkflowEngine``; it holds no analysis logic. Errors are raised as
``GVAError`` subclasses and mapped to exit codes by ``main()`` (2 for config/scope problems,
3 for runtime failures). A finished run exits 0, or 1 when new findings pass the gate.

Owned by workstream ``w9-workflow``.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Annotated, Any

import typer

from gva.errors import ConfigError, GVAError
from gva.interfaces.cli.coverage import CoverageOption
from gva.interfaces.cli.progress import ProgressOption, VerboseOption
from gva.settings import LLMMode

REPORT_FORMATS = ("json", "sarif", "markdown", "html")
# Environment variable for the one-time MFA code, so it never has to appear on the command line.
MFA_ENV = "GVA_MFA_TOKEN"


def parse_pairs(pairs: list[str] | None) -> dict[str, Any]:
    """Turn ``KEY=VALUE`` options into a dict; values stay text. A key given twice is an error."""
    parsed: dict[str, Any] = {}
    for pair in pairs or []:
        key, sep, value = pair.partition("=")
        key = key.strip()
        if not sep or not key:
            raise ConfigError(f"input {pair[:80]!r} must look like KEY=VALUE")
        if key in parsed:
            raise ConfigError(f"input {key!r} is given more than once")
        parsed[key] = value
    return parsed


def coerce_list_inputs(declared: dict[str, Any], given: dict[str, Any]) -> dict[str, Any]:
    """Text given for an input whose default is a list becomes a list.

    ``KEY=[...]`` is read as JSON; anything else is split on commas, so
    ``-i captures=one.pcap,two.pcap`` feeds a ``for_each`` over ``inputs.captures``.
    """
    coerced = dict(given)
    for key, value in given.items():
        if not isinstance(declared.get(key), list) or not isinstance(value, str):
            continue
        text = value.strip()
        if text.startswith("["):
            try:
                coerced[key] = json.loads(text)
            except ValueError:
                raise ConfigError(f"input {key!r} starts with '[' but is not a JSON list") from None
        else:
            coerced[key] = [part.strip() for part in text.split(",") if part.strip()]
    return coerced


def normalise_formats(names: list[str]) -> list[str]:
    """Lowercase format names, accept ``md`` for markdown, drop repeats and refuse unknown ones."""
    formats = ["markdown" if name.strip().lower() == "md" else name.strip().lower() for name in names]
    unknown = sorted(set(formats) - set(REPORT_FORMATS))
    if unknown:
        raise ConfigError(f"unknown report format {unknown}; use one of {', '.join(REPORT_FORMATS)} (or md)")
    return list(dict.fromkeys(formats))


def register(app: typer.Typer) -> None:
    """Add ``gva run`` to the root app."""

    @app.command("run")
    def run_command(
        workflow: Annotated[Path, typer.Argument(help="Workflow YAML file.")],
        input_pairs: Annotated[
            list[str] | None, typer.Option("--input", "-i", help="Workflow input as KEY=VALUE; repeatable.")
        ] = None,
        scope: Annotated[
            Path | None, typer.Option("--scope", help="Scope YAML file (overrides the workflow's).")
        ] = None,
        state: Annotated[Path | None, typer.Option("--state", help="State and findings database.")] = None,
        output: Annotated[
            list[str] | None,
            typer.Option("--output", "-o", help="Report format (json, sarif, markdown/md, html); repeatable."),
        ] = None,
        out_dir: Annotated[Path | None, typer.Option("--out-dir", help="Where reports are written.")] = None,
        fail_on: Annotated[
            str | None, typer.Option("--fail-on", help="Exit 1 on new findings at or above this.")
        ] = None,
        fail_on_conflict: Annotated[
            bool, typer.Option("--fail-on-conflict", help="CONFLICT findings also gate.")
        ] = False,
        llm_mode: Annotated[LLMMode | None, typer.Option("--llm-mode", help="blind-reveal, seeded or off.")] = None,
        providers: Annotated[str | None, typer.Option("--providers", help="Comma-separated providers.")] = None,
        allow_intrusive: Annotated[bool, typer.Option("--allow-intrusive", help="Permit intrusive tiers.")] = False,
        dry_run: Annotated[bool, typer.Option("--dry-run", help="Validate and print the plan; run nothing.")] = False,
        no_color: Annotated[bool, typer.Option("--no-color", help="Plain output.")] = False,
        quiet: Annotated[bool, typer.Option("--quiet", help="Only errors.")] = False,
        progress: ProgressOption = None,
        verbose: VerboseOption = False,
        coverage: CoverageOption = None,
    ) -> None:
        """Run a workflow file. Flags override the same settings inside the file."""
        # Imported here so `gva --help` stays fast and the module imports without the engine's extras.
        from gva.interfaces.cli import app as cli_app
        from gva.interfaces.cli.console import Console
        from gva.interfaces.cli.coverage import CoveragePrinter
        from gva.settings import load_settings
        from gva.workflow.engine import WorkflowEngine
        from gva.workflow.schema import Workflow

        console = Console(no_color=no_color, quiet=quiet)
        wf = _apply_overrides(
            Workflow.from_file(workflow), scope, state, out_dir, fail_on, fail_on_conflict, llm_mode, providers, output
        )
        inputs = coerce_list_inputs(wf.inputs, parse_pairs(input_pairs))
        if "mfa_token" not in inputs and os.environ.get(MFA_ENV):
            inputs["mfa_token"] = os.environ[MFA_ENV]
        settings = load_settings()
        engine = WorkflowEngine(settings, cli_app.build_runner(settings))
        if dry_run:
            for number, layer in enumerate(engine.plan(wf, inputs=inputs, allow_intrusive=allow_intrusive), 1):
                console.message(f"layer {number}: {', '.join(layer)}")
            return
        from gva.core.run import EventBus
        from gva.interfaces.cli.progress import ProgressPrinter

        bus = EventBus()
        printer = ProgressPrinter.from_settings(
            settings, mode=progress, verbose=verbose, quiet=quiet, no_color=no_color
        )
        try:
            with printer.watch(bus):
                outcome = asyncio.run(
                    engine.run_detailed(
                        wf,
                        inputs=inputs,
                        interactive=sys.stdin.isatty(),
                        allow_intrusive=allow_intrusive,
                        events=bus,
                    )
                )
        except KeyboardInterrupt:
            # Click would turn Ctrl-C into exit 1, which CI reads as "new findings". It is a runtime stop.
            raise GVAError("the run was interrupted; nothing was recorded and no ingest cursor moved") from None
        result = outcome.result
        shown = outcome.diff.new if outcome.diff is not None else result.ledger.findings
        if shown:
            console.finding_table(shown)
        for step_id, message in result.errors.items():
            console.error(f"step {step_id}: {message}")
        CoveragePrinter.from_settings(settings, flag=coverage, verbose=verbose, quiet=quiet).print(console, result)
        new = len(outcome.diff.new) if outcome.diff is not None else len(result.ledger.findings)
        console.message(f"run {result.run_id}: {len(result.ledger.findings)} findings, {new} new")
        for path in outcome.report_paths:
            console.message(f"report: {path}")
        raise typer.Exit(int(outcome.exit_code))


def _apply_overrides(
    wf: Any,
    scope: Path | None,
    state: Path | None,
    out_dir: Path | None,
    fail_on: str | None,
    fail_on_conflict: bool,
    llm_mode: LLMMode | None,
    providers: str | None,
    formats: list[str] | None = None,
) -> Any:
    """Command-line flags beat the workflow file. Returns a changed copy."""
    from gva.core.findings import Severity

    report = wf.report.model_copy(
        update={
            **({"formats": normalise_formats(formats)} if formats else {}),
            **({"out_dir": out_dir} if out_dir else {}),
            **({"fail_on": _severity(fail_on, Severity)} if fail_on else {}),
            **({"fail_on_conflict": True} if fail_on_conflict else {}),
        }
    )
    llm = wf.llm.model_copy(
        update={
            **({"mode": llm_mode} if llm_mode else {}),
            **({"providers": [p.strip() for p in providers.split(",") if p.strip()]} if providers else {}),
        }
    )
    return wf.model_copy(
        update={
            "report": report,
            "llm": llm,
            **({"scope": scope} if scope else {}),
            **({"state": state} if state else {}),
        }
    )


def _severity(name: str, severity: Any) -> Any:
    try:
        return severity.parse(name)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
