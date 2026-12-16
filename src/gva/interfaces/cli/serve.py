"""``gva serve``: run the REST API (and the web UI when it has been built)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from gva.errors import ConfigError, ToolUnavailable

WEB_HINT = "pip install 'gpt-vuln-analyzer[web]'"


def register(app: typer.Typer) -> None:
    """Add the ``serve`` command to the root app."""

    @app.command("serve")
    def serve_command(
        host: Annotated[str, typer.Option(help="Address to bind. Non-loopback needs GVA_API_TOKEN.")] = "127.0.0.1",
        port: Annotated[int, typer.Option(min=1, max=65535, help="Port to listen on.")] = 8000,
        cors_origin: Annotated[list[str] | None, typer.Option("--cors-origin", help="Allowed CORS origin; repeatable.")] = None,
        print_openapi: Annotated[Path | None, typer.Option("--print-openapi", help="Write the OpenAPI JSON here and exit.")] = None,
    ) -> None:
        """Start the REST API on 127.0.0.1:8000 by default."""
        try:
            import uvicorn

            from gva.interfaces.api.app import create_app, export_openapi
        except ImportError as exc:
            raise ToolUnavailable("the API server needs the web extra", install_hint=WEB_HINT) from exc
        from gva.core.tool import registry
        from gva.interfaces.cli.app import build_runner
        from gva.settings import load_settings
        from gva.store.findings_db import FindingsDB
        from gva.workflow.engine import WorkflowEngine

        settings = load_settings()
        runner = build_runner(settings)
        api = create_app(
            settings,
            runner,
            WorkflowEngine(settings, runner),
            FindingsDB(settings.state_path),
            registry,
            host=host,
            cors_origins=cors_origin or [],
        )
        if "*" in (cors_origin or []) and settings.api_token is not None:
            raise ConfigError("refusing CORS origin '*' while a token is configured")
        if print_openapi is not None:
            print_openapi.write_text(export_openapi(api), encoding="utf-8")
            return
        uvicorn.run(api, host=host, port=port)
