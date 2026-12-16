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

from enum import IntEnum
from pathlib import Path
from typing import TYPE_CHECKING, Annotated

import typer

from gva.settings import LLMMode

if TYPE_CHECKING:
    from gva.core.run import Runner
    from gva.settings import Settings


class ExitCode(IntEnum):
    """Process exit codes shared by every command."""

    OK = 0
    FINDINGS = 1
    USAGE = 2
    RUNTIME = 3


app = typer.Typer(
    name="gva",
    help="Hybrid deterministic and LLM security triage.",
    no_args_is_help=True,
    rich_markup_mode=None,
)
scope_app = typer.Typer(help="Check targets against a scope file.", no_args_is_help=True)
findings_app = typer.Typer(help="Look at recorded findings.", no_args_is_help=True)
app.add_typer(scope_app, name="scope")
app.add_typer(findings_app, name="findings")


def build_runner(settings: Settings) -> Runner:
    """The ``Runner`` every CLI command uses. Tests monkeypatch this to inject stub models."""
    raise NotImplementedError("Task 12")


def main() -> None:
    """Console-script entry point.

    Loads ``gva.cli`` entry points (warning on any that fail), runs ``app``, and maps errors
    to exit codes: ``ConfigError``, ``ScopeViolation``, ``ToolUnavailable`` and
    ``PromptRequired`` -> ``USAGE``; any other ``GVAError`` -> ``RUNTIME``.
    """
    raise NotImplementedError("Task 12")


@app.callback()
def root(
    version: Annotated[bool, typer.Option("--version", help="Show the version and exit.", is_eager=True)] = False,
) -> None:
    """Hybrid deterministic and LLM security triage."""
    raise NotImplementedError("Task 12")


@app.command("tools")
def tools_command() -> None:
    """List every tool with its safety tier and whether it can run here."""
    raise NotImplementedError("Task 12")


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
) -> None:
    """Run one tool and report its findings.

    ``--target`` fills the input field marked ``primary`` and, without ``--scope``, builds
    ``Scope.single_target``. The run is recorded in the findings database; the exit code is
    ``FINDINGS`` when new findings (diffed against the last run of this tool) pass the gate.
    Prompts happen only when stdin is a TTY.
    """
    raise NotImplementedError("Task 12")


@scope_app.command("check")
def scope_check_command(
    target: Annotated[str, typer.Argument(help="IP, CIDR, domain or URL to check.")],
    scope: Annotated[Path, typer.Option("--scope", help="Scope YAML file.")],
) -> None:
    """Say whether a target is in scope, and which rule decided."""
    raise NotImplementedError("Task 12")


@findings_app.command("diff")
def findings_diff_command(
    run: Annotated[str, typer.Option("--run", help="Run ID to compare with the run before it.")],
    state: Annotated[Path | None, typer.Option("--state", help="Findings database (default: settings).")] = None,
) -> None:
    """Show new, unchanged and resolved findings for a run."""
    raise NotImplementedError("Task 12")
