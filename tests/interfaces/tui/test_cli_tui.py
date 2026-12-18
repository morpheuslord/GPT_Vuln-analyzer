"""``gva tui`` registration and its guard rails."""

import re
import subprocess
import sys

import pytest
import typer
from typer.testing import CliRunner

from gva.errors import PromptRequired, ToolUnavailable
from gva.interfaces.cli import tui as cli_tui
from gva.interfaces.cli.tui import TuiLauncher, register


def make_cli():
    app = typer.Typer()

    @app.command("other")
    def other() -> None: ...

    register(app)
    return app


def test_command_is_registered():
    result = CliRunner().invoke(make_cli(), ["tui", "--help"])
    assert result.exit_code == 0
    # On CI, rich forces colour and styles each option name in pieces, so read the help as plain text.
    text = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    assert "--theme" in text and "--state" in text and "--no-color" in text


def test_bad_theme_is_a_usage_error():
    result = CliRunner().invoke(make_cli(), ["tui", "--theme", "neon"])
    assert result.exit_code == 2


def test_missing_textual_gives_install_hint(monkeypatch):
    monkeypatch.setattr(cli_tui.importlib.util, "find_spec", lambda name: None)
    with pytest.raises(ToolUnavailable) as caught:
        TuiLauncher.require_textual()
    assert "gpt-vuln-analyzer[tui]" in caught.value.install_hint


def test_non_tty_refused_before_anything_starts(monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    with pytest.raises(PromptRequired, match="interactive terminal"):
        TuiLauncher.require_terminal()


def test_run_checks_textual_first(monkeypatch):
    monkeypatch.setattr(cli_tui.importlib.util, "find_spec", lambda name: None)
    with pytest.raises(ToolUnavailable):
        TuiLauncher().run("dark", None, False)


def test_run_refuses_without_terminal(monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    with pytest.raises(PromptRequired):
        TuiLauncher().run("dark", None, True)


def test_module_imports_without_textual():
    code = "import sys; sys.modules['textual'] = None; import gva.interfaces.cli.tui"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)  # noqa: S603
    assert done.returncode == 0, done.stderr
