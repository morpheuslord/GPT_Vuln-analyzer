"""``gva intel``: download and inspect the offline intel snapshots."""

from __future__ import annotations

import asyncio
import json
from typing import Annotated

import typer

from gva.errors import ConfigError, GVAError
from gva.interfaces.cli.app import ExitCode
from gva.interfaces.cli.console import Console
from gva.intel.updater import IntelUpdater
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
) -> None:
    """Download the selected sources (all by default) into the local intel database."""
    console = Console(quiet=quiet)
    try:
        report = asyncio.run(build_updater().update(source, parse_overrides(url)))
    except GVAError as exc:
        raise fail(console, exc) from exc
    for name, result in report.results.items():
        if result.ok and result.snapshot:
            console.message(f"{name}: ok, {result.snapshot.records} records")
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
            console.message(f"{row.source:<10} MISSING")
            continue
        flag = "STALE" if row.stale else "ok"
        console.message(f"{row.source:<10} {row.fetched_at:%Y-%m-%d} {row.age_days:6.1f}d {row.records:>9} {flag}")
