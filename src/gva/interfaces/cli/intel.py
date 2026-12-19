"""``gva intel``: download and inspect the offline intel snapshots."""

from __future__ import annotations

import asyncio
import json
from typing import Annotated

import typer

from gva.core.run import EventBus
from gva.errors import ConfigError, ExitCode, GVAError
from gva.intel.updater import IntelUpdater
from gva.interfaces.cli.console import Console
from gva.interfaces.cli.progress import ProgressOption, ProgressPrinter, VerboseOption
from gva.settings import load_settings

app = typer.Typer(
    name="intel", help="Download and inspect offline threat intel.", no_args_is_help=True, rich_markup_mode=None
)


def build_updater() -> IntelUpdater:
    """The updater the commands use. Tests monkeypatch this to inject a mocked HTTP client."""
    return IntelUpdater(load_settings())


def fail(console: Console, exc: GVAError) -> typer.Exit:
    """Print the error (even with --quiet) and pick the exit code: 2 for bad input, 3 otherwise."""
    console.error(f"error: {exc}")
    return typer.Exit(int(ExitCode.USAGE if isinstance(exc, ConfigError) else ExitCode.RUNTIME))


def parse_overrides(pairs: list[str] | None) -> dict[str, str]:
    """``["kev=https://mirror/kev.json"]`` -> ``{"kev": "https://mirror/kev.json"}``. The updater checks https."""
    out: dict[str, str] = {}
    for pair in pairs or []:
        name, sep, url = pair.partition("=")
        if not sep or not name or not url:
            raise ConfigError(f"--url expects NAME=URL, got {pair!r}")
        out[name] = url
    return out


@app.command("update")
def update_command(
    source: Annotated[list[str] | None, typer.Option("--source", "-s", help="Source to update; repeatable.")] = None,
    url: Annotated[list[str] | None, typer.Option("--url", help="Override a source URL as NAME=URL (https).")] = None,
    quiet: Annotated[bool, typer.Option("--quiet", help="Only errors.")] = False,
    no_color: Annotated[bool, typer.Option("--no-color", help="Plain output.")] = False,
    progress: ProgressOption = None,
    verbose: VerboseOption = False,
) -> None:
    """Download the selected sources (all by default) into the local intel database.

    Shows each source as it downloads (bytes so far), parses and stores, on stderr.
    """
    console = Console(no_color=no_color, quiet=quiet)
    bus = EventBus()
    try:
        # Inside the try: loading settings can fail with a ConfigError, which exits 2.
        updater = build_updater()
        if updater.rules_printer is None and not quiet:
            updater.rules_printer = lambda line: typer.echo(line, err=True)
        printer = ProgressPrinter.from_settings(
            updater.settings, mode=progress, verbose=verbose, quiet=quiet, no_color=no_color
        )
        with printer.watch(bus):
            report = asyncio.run(updater.update(source, parse_overrides(url), events=bus))
    except GVAError as exc:
        raise fail(console, exc) from exc
    for name, result in report.results.items():
        if result.ok and result.snapshot:
            console.message(f"{name}: ok, {result.snapshot.records} records")
        elif result.ok:
            console.message(f"{name}: ok, {result.detail}")
        else:
            console.error(f"{name}: FAILED, {result.error}")
    if not report.all_ok:
        raise typer.Exit(int(ExitCode.RUNTIME))


@app.command("status")
def status_command(
    as_json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
) -> None:
    """Show when each source was last downloaded and which ones are stale or missing."""
    console = Console()
    try:
        rows = build_updater().status()
    except GVAError as exc:
        raise fail(console, exc) from exc
    if as_json:
        typer.echo(json.dumps([r.model_dump(mode="json") for r in rows], indent=2))
        return
    for row in rows:
        if row.missing:
            console.message(f"{row.source:<14} MISSING")
            continue
        flag = "STALE" if row.stale else "ok"
        console.message(f"{row.source:<14} {row.fetched_at:%Y-%m-%d} {row.age_days:6.1f}d {row.records:>9} {flag}")
