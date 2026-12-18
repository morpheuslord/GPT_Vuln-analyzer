"""``gva serve``: run the REST API (and the web UI when it has been built)."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Annotated

import typer

from gva.errors import ToolUnavailable

if TYPE_CHECKING:
    from gva.settings import Settings

WEB_HINT = "pip install 'gpt-vuln-analyzer[web]'"
COMMAND = "serve"
EVENTS_ROUTE = "/runs/{id}/events"


def base_url(host: str, port: int) -> str:
    """``http://127.0.0.1:8000/``, with an IPv6 address in brackets."""
    bare = host.strip().strip("[]")
    shown = f"[{bare}]" if ":" in bare else bare
    return f"http://{shown}:{port}/"


def startup_lines(host: str, port: int, *, web_ui: bool) -> list[str]:
    """What ``gva serve`` prints on stderr before it starts listening.

    Never holds the API token: a client is told where to send it, not what it is.
    """
    url = base_url(host, port)
    lines = [f"GVA API listening on {url}  (Ctrl-C to stop)"]
    if web_ui:
        lines.append(f"Web UI: {url}  (each run's page shows its progress live)")
    lines.append(
        f"Live progress: GET {EVENTS_ROUTE} streams a run's stage, progress, warning and finding "
        "events as server-sent events"
    )
    return lines


def _usable_providers(settings: Settings) -> list[str]:
    """The configured LLM providers that can be used right now (for ``GET /health``)."""
    from gva.llm.providers import ProviderRegistry

    providers = ProviderRegistry(settings)
    usable, _ = providers.usable(providers.normalize(settings.providers))
    return usable


def register(app: typer.Typer) -> None:
    """Add the ``serve`` command to the root app.

    The root app registers it directly and ``main()`` also loads it through the ``gva.cli``
    entry point, so a second call is a no-op.
    """
    if any(command.name == COMMAND for command in app.registered_commands):
        return

    @app.command(COMMAND)
    def serve_command(
        host: Annotated[str, typer.Option(help="Address to bind. Non-loopback needs GVA_API_TOKEN.")] = "127.0.0.1",
        port: Annotated[int, typer.Option(min=1, max=65535, help="Port to listen on.")] = 8000,
        cors_origin: Annotated[
            list[str] | None, typer.Option("--cors-origin", help="Allowed CORS origin; repeatable.")
        ] = None,
        print_openapi: Annotated[
            Path | None, typer.Option("--print-openapi", help="Write the OpenAPI JSON here and exit.")
        ] = None,
    ) -> None:
        """Start the REST API on 127.0.0.1:8000 by default."""
        try:
            import uvicorn

            from gva.interfaces.api.app import create_app, export_openapi
        except ImportError as exc:
            raise ToolUnavailable("the API server needs the web extra", install_hint=WEB_HINT) from exc
        from gva.core.tool import FileRoot, registry
        from gva.interfaces.cli.app import build_runner
        from gva.settings import load_settings
        from gva.store.findings_db import FindingsDB
        from gva.workflow.engine import WorkflowEngine

        settings = load_settings()
        runner = build_runner(settings)
        api = create_app(
            settings,
            runner,
            WorkflowEngine(settings, runner, file_root=FileRoot(Path.cwd())),
            FindingsDB(settings.state_path),
            registry,
            host=host,
            cors_origins=cors_origin or [],
            workflow_root=Path.cwd(),
            providers_usable=lambda: _usable_providers(settings),
        )
        if print_openapi is not None:
            print_openapi.write_text(export_openapi(api), encoding="utf-8")
            return
        from gva.interfaces.api.static import StaticUI

        for line in startup_lines(host, port, web_ui=StaticUI().available):
            typer.echo(line, err=True)
        uvicorn.run(api, host=host.strip("[]"), port=port)
