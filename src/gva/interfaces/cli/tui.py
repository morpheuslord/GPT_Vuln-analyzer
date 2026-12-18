"""``gva tui``: start the full-screen terminal UI.

The module imports without Textual installed; the extra is only needed when the command runs.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path
from typing import Annotated, Literal

import typer

from gva.errors import PromptRequired, ToolUnavailable
from gva.settings import load_settings


class TuiLauncher:
    """Checks the terminal and the extra, then builds and runs the app."""

    INSTALL_HINT = "pip install 'gpt-vuln-analyzer[tui]'"
    STARTUP_LINE = "Starting the GVA terminal UI: view 2 shows a run's stages, tasks and events live; q quits."

    @staticmethod
    def require_textual() -> None:
        if importlib.util.find_spec("textual") is None:
            raise ToolUnavailable("The terminal UI needs Textual, which is not installed.", TuiLauncher.INSTALL_HINT)

    @staticmethod
    def require_terminal() -> None:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise PromptRequired("gva tui needs an interactive terminal. Use `gva scan` or `gva run` in scripts.")

    def run(self, theme: Literal["dark", "light"], state: Path | None, no_color: bool) -> None:
        self.require_textual()
        self.require_terminal()
        if no_color:
            os.environ["NO_COLOR"] = "1"
        from gva.interfaces.cli.app import build_runner
        from gva.interfaces.tui.app import GvaTuiApp
        from gva.interfaces.tui.backend import LiveBackend
        from gva.interfaces.tui.theme import Look

        settings = load_settings()
        backend = LiveBackend(settings, runner=build_runner(settings), state_path=state)
        typer.echo(self.STARTUP_LINE, err=True)
        GvaTuiApp(backend, theme_name=Look.LIGHT_NAME if theme == "light" else Look.DARK_NAME).run()


def register(app: typer.Typer) -> None:
    """Add ``gva tui`` to the root app."""

    @app.command("tui")
    def tui_command(
        theme: Annotated[str, typer.Option("--theme", help="dark or light.")] = "dark",
        state: Annotated[Path | None, typer.Option("--state", help="Findings database (default: settings).")] = None,
        no_color: Annotated[bool, typer.Option("--no-color", help="Plain output.")] = False,
    ) -> None:
        """Open the full-screen terminal UI."""
        if theme not in ("dark", "light"):
            raise typer.BadParameter("Use dark or light.", param_hint="--theme")
        TuiLauncher().run("light" if theme == "light" else "dark", state, no_color)
