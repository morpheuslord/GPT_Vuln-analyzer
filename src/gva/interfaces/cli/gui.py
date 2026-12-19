"""``gva gui``: start the API and web UI on this machine and open it in a browser.

It is ``gva serve`` with three differences: it only ever binds to a loopback address (use
``gva serve`` with a token for remote access), it moves to the next free port when the
requested one is busy, and it opens the browser once the server is accepting connections.
"""

from __future__ import annotations

import importlib
import ipaddress
import socket
import threading
import time
import webbrowser
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Protocol

import typer

from gva.errors import RECOVERABLE_ERRORS, ConfigError, ToolUnavailable
from gva.interfaces.web.assets import WebAssets

if TYPE_CHECKING:
    from gva.settings import Settings

WEB_HINT = "pip install 'gva-analyzer[web]'"


def _echo_err(line: str) -> None:
    """Startup lines go to stderr, like all progress output, so stdout stays free."""
    typer.echo(line, err=True)


class ServerLike(Protocol):
    """What ``GuiLauncher`` needs from a server; ``uvicorn.Server`` fits."""

    started: bool
    should_exit: bool

    def run(self) -> None: ...


ServerFactory = Callable[["Settings", str, int], ServerLike]


class GuiLauncher:
    """Serves the built web UI on a loopback port and opens the browser when it is ready."""

    PORT_TRIES = 21  # the requested port and the next twenty
    START_TIMEOUT = 15.0
    POLL_SECONDS = 0.05

    def __init__(
        self,
        settings: Settings,
        *,
        host: str = "127.0.0.1",
        port: int = 8000,
        open_browser: Callable[[str], bool] = webbrowser.open,
        server_factory: ServerFactory | None = None,
        assets: WebAssets | None = None,
        echo: Callable[[str], None] = _echo_err,
        start_timeout: float = START_TIMEOUT,
    ) -> None:
        if not self.is_loopback(host):
            raise ConfigError("gva gui only binds to this machine; use gva serve for remote access")
        self.settings = settings
        self.host = host.strip().strip("[]")
        self.port = port
        self.open_browser = open_browser
        self.server_factory = server_factory or self._default_server
        self.assets = assets or WebAssets()
        self.echo = echo
        self.start_timeout = start_timeout

    @staticmethod
    def is_loopback(host: str) -> bool:
        text = host.strip().strip("[]")
        if text.lower() == "localhost":
            return True
        try:
            return ipaddress.ip_address(text).is_loopback
        except ValueError:
            return False

    def url(self, port: int) -> str:
        """The address to open: ``http://127.0.0.1:8000/``, with IPv6 hosts in brackets."""
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"http://{host}:{port}/"

    def pick_port(self) -> int:
        """The requested port when it is free, else the next free one (up to twenty more)."""
        if not 1 <= self.port <= 65535:
            raise ConfigError(f"port must be between 1 and 65535, not {self.port}")
        last = min(self.port + self.PORT_TRIES - 1, 65535)
        for candidate in range(self.port, last + 1):
            if self._is_free(candidate):
                return candidate
        raise ConfigError(f"no free port between {self.port} and {last}; pass --port to pick another")

    def _is_free(self, port: int) -> bool:
        family = socket.AF_INET6 if ":" in self.host else socket.AF_INET
        bind_host = "127.0.0.1" if self.host.lower() == "localhost" else self.host
        with socket.socket(family, socket.SOCK_STREAM) as probe:
            # Same option uvicorn uses, so a port left in TIME_WAIT is not reported as busy.
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind((bind_host, port))
            except OSError:
                return False
        return True

    def run(self, browser: bool = True) -> None:
        """Serve until interrupted. Blocks; Ctrl-C returns cleanly."""
        self.assets.require_built()
        port = self.pick_port()
        server = self.server_factory(self.settings, self.host, port)
        url = self.url(port)
        self.echo(f"GVA web UI: {url}  (Ctrl-C to stop)")
        self.echo(
            "Live progress: each run's page updates as it runs; the API streams the same events "
            f"at {url}runs/{{id}}/events"
        )
        stop = threading.Event()
        watcher = None
        if browser:
            watcher = threading.Thread(target=self._open_when_started, args=(server, url, stop), daemon=True)
            watcher.start()
        try:
            server.run()
        except KeyboardInterrupt:
            server.should_exit = True
        finally:
            stop.set()
            if watcher is not None:
                watcher.join(timeout=1.0)

    def _open_when_started(self, server: ServerLike, url: str, stop: threading.Event) -> None:
        """Wait for the server to accept connections, then open the browser once."""
        deadline = time.monotonic() + self.start_timeout
        while True:
            if server.started:
                self._open(url)
                return
            if stop.is_set() or time.monotonic() >= deadline:
                return
            stop.wait(self.POLL_SECONDS)

    def _open(self, url: str) -> None:
        try:
            opened = self.open_browser(url)
        except (webbrowser.Error, OSError):
            opened = False
        if not opened:
            self.echo(f"Could not open a browser. Open {url} yourself.")

    @staticmethod
    def usable_providers(settings: Settings) -> list[str]:
        """The configured LLM providers that can be used right now, for ``GET /health``."""
        from gva.llm.providers import ProviderRegistry

        try:
            providers = ProviderRegistry(settings)
            usable, _ = providers.usable(providers.normalize(settings.providers))
        except RECOVERABLE_ERRORS:  # a broken provider setup must not turn GET /health into a 500
            return []
        return usable

    def _default_server(self, settings: Settings, host: str, port: int) -> ServerLike:
        """The API app with the web UI, run by uvicorn. Imports lazily: the web extra is optional."""
        try:
            importlib.import_module("fastapi")
            uvicorn = importlib.import_module("uvicorn")
            api_app = importlib.import_module("gva.interfaces.api.app")
        except ImportError as exc:
            missing = exc.name if isinstance(exc, ModuleNotFoundError) else None
            if missing and missing.startswith("gva."):
                # The extra is installed but this build of GVA has no REST API module.
                raise ToolUnavailable(f"gva gui needs the REST API server ({missing}), which this build lacks") from exc
            raise ToolUnavailable("gva gui needs the web extra", install_hint=WEB_HINT) from exc
        from gva.core.tool import FileRoot, registry
        from gva.interfaces.cli.app import build_runner
        from gva.store.findings_db import FindingsDB
        from gva.workflow.engine import WorkflowEngine

        runner = build_runner(settings)
        # Same wiring as ``gva serve``: without providers_usable the UI would see no
        # provider and switch model analysis off for every run.
        app = api_app.create_app(
            settings,
            runner,
            WorkflowEngine(settings, runner, file_root=FileRoot(Path.cwd())),
            FindingsDB(settings.state_path),
            registry,
            host=host,
            static_dir=self.assets.root,
            workflow_root=Path.cwd(),
            providers_usable=lambda: self.usable_providers(settings),
        )
        server: ServerLike = uvicorn.Server(uvicorn.Config(app, host=host, port=port, log_level="warning"))
        return server


def register(app: typer.Typer) -> None:
    """Add the ``gui`` command to the root app. A second call is a no-op, as for ``gva serve``."""
    if any(command.name == "gui" for command in app.registered_commands):
        return

    @app.command("gui")
    def gui_command(
        port: Annotated[int, typer.Option(help="Port to try first; the next free one is used if it is busy.")] = 8000,
        no_browser: Annotated[
            bool, typer.Option("--no-browser", help="Print the address instead of opening it.")
        ] = False,
    ) -> None:
        """Start GVA on 127.0.0.1 and open the web UI in your browser."""
        from gva.settings import load_settings

        GuiLauncher(load_settings(), port=port).run(browser=not no_browser)
