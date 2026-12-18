"""``gva gui``: loopback-only, free-port picking, browser opening and error paths.

No real server runs here: ``server_factory`` hands back fakes. Port tests bind real
sockets on 127.0.0.1 only.
"""

from __future__ import annotations

import re
import socket
import sys
import threading
import types
import webbrowser
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import typer
from typer.testing import CliRunner

from gva.errors import ConfigError, ToolUnavailable
from gva.interfaces.cli import gui as gui_module
from gva.interfaces.cli.gui import GuiLauncher
from gva.interfaces.web.assets import BUILD_COMMAND, WebAssets
from gva.settings import Settings


class FakeServer:
    """Stands in for ``uvicorn.Server``: 'starts', optionally waits, then returns."""

    def __init__(
        self, *, starts: bool = True, hold: threading.Event | None = None, raises: BaseException | None = None
    ) -> None:
        self.started = False
        self.should_exit = False
        self.ran = False
        self._starts = starts
        self._hold = hold
        self._raises = raises

    def run(self) -> None:
        self.ran = True
        if self._starts:
            self.started = True
        if self._hold is not None:
            self._hold.wait(timeout=2.0)
        if self._raises is not None:
            raise self._raises


class Opener:
    """Records browser opens; can report failure or raise like ``webbrowser`` does."""

    def __init__(self, result: bool = True, error: Exception | None = None, opened: threading.Event | None = None):
        self.urls: list[str] = []
        self._result = result
        self._error = error
        self._opened = opened

    def __call__(self, url: str) -> bool:
        self.urls.append(url)
        if self._opened is not None:
            self._opened.set()
        if self._error is not None:
            raise self._error
        return self._result


@pytest.fixture
def built(tmp_path: Path) -> WebAssets:
    root = tmp_path / "static"
    root.mkdir()
    (root / "index.html").write_text("<!doctype html>", encoding="utf-8")
    return WebAssets(root)


@pytest.fixture
def free_port() -> Iterator[int]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    yield port


def launcher(built: WebAssets, port: int, **kwargs: Any) -> tuple[GuiLauncher, list[str]]:
    lines: list[str] = []
    kwargs.setdefault("server_factory", lambda settings, host, p: FakeServer())
    kwargs.setdefault("open_browser", Opener())
    return GuiLauncher(Settings(), port=port, assets=built, echo=lines.append, **kwargs), lines


# --- address and port ----------------------------------------------------------------------


def test_url_for_ipv4_and_ipv6_loopback(built: WebAssets) -> None:
    assert GuiLauncher(Settings(), assets=built).url(8000) == "http://127.0.0.1:8000/"
    assert GuiLauncher(Settings(), host="::1", assets=built).url(8123) == "http://[::1]:8123/"
    assert GuiLauncher(Settings(), host="[::1]", assets=built).url(1) == "http://[::1]:1/"
    assert GuiLauncher(Settings(), host="localhost", assets=built).url(9) == "http://localhost:9/"


# Every one of these must be refused: wildcard binds, other machines, names that only look local.
REMOTE_HOSTS = ["0.0.0.0", "192.0.2.1", "example.com", "", "::", "127.0.0.1.example.net"]


@pytest.mark.parametrize("host", REMOTE_HOSTS)
def test_non_loopback_hosts_are_refused(built: WebAssets, host: str) -> None:
    with pytest.raises(ConfigError, match="use gva serve"):
        GuiLauncher(Settings(), host=host, assets=built)


def test_pick_port_keeps_a_free_requested_port(built: WebAssets, free_port: int) -> None:
    gui, _ = launcher(built, free_port)
    assert gui.pick_port() == free_port


def test_pick_port_skips_a_busy_port(built: WebAssets) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        taken = busy.getsockname()[1]
        if taken >= 65535:
            pytest.skip("no room above the ephemeral port")
        gui, _ = launcher(built, taken)
        picked = gui.pick_port()
    assert picked != taken
    assert taken < picked <= taken + 20


def test_all_ports_busy_is_a_config_error(built: WebAssets, monkeypatch: pytest.MonkeyPatch) -> None:
    gui, _ = launcher(built, 40000)
    monkeypatch.setattr(gui, "_is_free", lambda port: False)
    with pytest.raises(ConfigError, match="no free port between 40000 and 40020"):
        gui.pick_port()


def test_port_search_stops_at_65535(built: WebAssets, monkeypatch: pytest.MonkeyPatch) -> None:
    gui, _ = launcher(built, 65530)
    tried: list[int] = []

    def busy(port: int) -> bool:
        tried.append(port)
        return False

    monkeypatch.setattr(gui, "_is_free", busy)
    with pytest.raises(ConfigError):
        gui.pick_port()
    assert tried == list(range(65530, 65536))


@pytest.mark.parametrize("port", [0, -1, 65536, 70000])
def test_out_of_range_port_is_a_config_error(built: WebAssets, port: int) -> None:
    gui, _ = launcher(built, port)
    with pytest.raises(ConfigError, match="between 1 and 65535"):
        gui.pick_port()


# --- running ---------------------------------------------------------------------------------


def test_run_opens_the_browser_once_after_the_server_started(built: WebAssets, free_port: int) -> None:
    opened = threading.Event()
    opener = Opener(opened=opened)
    server = FakeServer(hold=opened)
    gui, lines = launcher(built, free_port, open_browser=opener, server_factory=lambda s, h, p: server)
    gui.run()
    assert server.ran
    assert opener.urls == [f"http://127.0.0.1:{free_port}/"]
    assert any(f"http://127.0.0.1:{free_port}/" in line for line in lines)
    assert any(f"http://127.0.0.1:{free_port}/runs/{{id}}/events" in line for line in lines)


def test_default_echo_writes_to_stderr(built: WebAssets, free_port: int, capsys: pytest.CaptureFixture[str]) -> None:
    gui = GuiLauncher(Settings(), port=free_port, assets=built, server_factory=lambda s, h, p: FakeServer())
    gui.run(browser=False)
    captured = capsys.readouterr()
    assert f"http://127.0.0.1:{free_port}/" in captured.err
    assert "Live progress" in captured.err
    assert captured.out == ""


def test_run_passes_loopback_host_and_picked_port_to_the_factory(built: WebAssets, free_port: int) -> None:
    seen: dict[str, Any] = {}

    def factory(settings: Settings, host: str, port: int) -> FakeServer:
        seen.update(host=host, port=port)
        return FakeServer()

    gui, _ = launcher(built, free_port, server_factory=factory)
    gui.run(browser=False)
    assert seen == {"host": "127.0.0.1", "port": free_port}


def test_no_browser_never_opens(built: WebAssets, free_port: int) -> None:
    opener = Opener()
    gui, lines = launcher(built, free_port, open_browser=opener)
    gui.run(browser=False)
    assert opener.urls == []
    assert any("http://127.0.0.1:" in line for line in lines)


@pytest.mark.parametrize("failure", [{"result": False}, {"error": webbrowser.Error("no browser")}])
def test_browser_failure_still_serves_and_prints_the_url(
    built: WebAssets, free_port: int, failure: dict[str, Any]
) -> None:
    opened = threading.Event()
    opener = Opener(opened=opened, **failure)
    server = FakeServer(hold=opened)
    gui, lines = launcher(built, free_port, open_browser=opener, server_factory=lambda s, h, p: server)
    gui.run()
    assert server.ran
    assert opener.urls == [f"http://127.0.0.1:{free_port}/"]
    assert any(f"Open http://127.0.0.1:{free_port}/" in line for line in lines)


def test_a_server_that_never_starts_does_not_open_the_browser(built: WebAssets, free_port: int) -> None:
    opener = Opener()
    server = FakeServer(starts=False)
    gui, _ = launcher(built, free_port, open_browser=opener, server_factory=lambda s, h, p: server, start_timeout=0.2)
    gui.run()
    assert opener.urls == []


def test_keyboard_interrupt_returns_cleanly(built: WebAssets, free_port: int) -> None:
    server = FakeServer(raises=KeyboardInterrupt())
    gui, _ = launcher(built, free_port, server_factory=lambda s, h, p: server)
    gui.run(browser=False)
    assert server.should_exit is True


def test_unbuilt_assets_stop_before_any_server(tmp_path: Path, free_port: int) -> None:
    made: list[int] = []

    def factory(settings: Settings, host: str, port: int) -> FakeServer:
        made.append(port)
        return FakeServer()

    gui = GuiLauncher(
        Settings(),
        port=free_port,
        assets=WebAssets(tmp_path / "missing"),
        server_factory=factory,
        echo=lambda line: None,
    )
    with pytest.raises(ConfigError, match="npm ci && npm run build"):
        gui.run()
    assert made == []


def test_missing_web_extra_names_the_install_hint(
    built: WebAssets, free_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "fastapi", None)
    gui = GuiLauncher(Settings(), port=free_port, assets=built, echo=lambda line: None)
    with pytest.raises(ToolUnavailable) as caught:
        gui.run(browser=False)
    assert caught.value.install_hint == "pip install 'gpt-vuln-analyzer[web]'"


def test_missing_api_module_is_not_blamed_on_the_extra(
    built: WebAssets, free_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_import(name: str) -> types.ModuleType:
        if name.startswith("gva."):
            raise ModuleNotFoundError(f"No module named {name!r}", name=name)
        return types.ModuleType(name)

    monkeypatch.setattr(gui_module.importlib, "import_module", fake_import)
    gui = GuiLauncher(Settings(), port=free_port, assets=built, echo=lambda line: None)
    with pytest.raises(ToolUnavailable, match="REST API server") as caught:
        gui.run(browser=False)
    assert caught.value.install_hint is None


# --- the command -----------------------------------------------------------------------------


@pytest.fixture
def cli() -> typer.Typer:
    app = typer.Typer()
    gui_module.register(app)

    @app.command("noop")
    def noop() -> None:  # keeps Typer in multi-command mode
        pass

    return app


def test_command_is_registered_with_its_options(cli: typer.Typer) -> None:
    result = CliRunner().invoke(cli, ["gui", "--help"])
    assert result.exit_code == 0
    # On CI, rich forces colour and styles each option name in pieces, so read the help as plain text.
    text = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    assert "--port" in text
    assert "--no-browser" in text


def test_command_runs_the_launcher(cli: typer.Typer, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[int, bool]] = []

    def fake_run(self: GuiLauncher, browser: bool = True) -> None:
        calls.append((self.port, browser))

    monkeypatch.setattr(GuiLauncher, "run", fake_run)
    result = CliRunner().invoke(cli, ["gui", "--port", "8123", "--no-browser"])
    assert result.exit_code == 0, result.output
    assert calls == [(8123, False)]


def test_command_with_unbuilt_assets_raises_the_build_command(
    cli: typer.Typer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(gui_module, "WebAssets", lambda: WebAssets(Path("/nonexistent/gva-static")))
    result = CliRunner().invoke(cli, ["gui", "--no-browser"])
    assert isinstance(result.exception, ConfigError)
    assert BUILD_COMMAND in str(result.exception)


def test_registering_twice_adds_one_command() -> None:
    app = typer.Typer()
    gui_module.register(app)
    gui_module.register(app)
    assert [command.name for command in app.registered_commands] == ["gui"]


def test_root_cli_maps_unbuilt_assets_to_exit_2(monkeypatch: pytest.MonkeyPatch) -> None:
    from gva.interfaces.cli import app as root

    monkeypatch.setattr(gui_module, "WebAssets", lambda: WebAssets(Path("/nonexistent/gva-static")))
    # Register on a copy of the command list so the shared root app is left as it was.
    monkeypatch.setattr(root.app, "registered_commands", list(root.app.registered_commands))
    gui_module.register(root.app)
    result = CliRunner().invoke(root.app, ["gui", "--no-browser"])
    assert result.exit_code == 2
    assert BUILD_COMMAND in result.output
