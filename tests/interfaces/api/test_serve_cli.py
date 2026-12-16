"""``gva serve`` command."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import typer
from typer.testing import CliRunner

from gva.interfaces.cli import serve as serve_module
from tests.interfaces.api.conftest import FakeEngine, FakeRegistry, FakeRunner


@pytest.fixture
def cli(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> tuple[typer.Typer, dict[str, Any]]:
    seen: dict[str, Any] = {}
    runner = FakeRunner()
    monkeypatch.setattr("gva.interfaces.cli.app.build_runner", lambda settings: runner)
    monkeypatch.setattr("gva.workflow.engine.WorkflowEngine", lambda settings, r: FakeEngine(runner))
    monkeypatch.setattr("gva.store.findings_db.FindingsDB", lambda path: object())
    monkeypatch.setattr("gva.core.tool.registry", FakeRegistry())
    monkeypatch.setattr("uvicorn.run", lambda app, host, port: seen.update(host=host, port=port))
    app = typer.Typer()
    serve_module.register(app)

    @app.command("noop")
    def noop() -> None:  # keeps Typer in multi-command mode
        pass

    return app, seen


def test_defaults_bind_loopback_8000(cli) -> None:  # type: ignore[no-untyped-def]
    app, seen = cli
    assert CliRunner().invoke(app, ["serve"]).exit_code == 0
    assert seen == {"host": "127.0.0.1", "port": 8000}


def test_non_loopback_without_token_refused(cli) -> None:  # type: ignore[no-untyped-def]
    app, seen = cli
    res = CliRunner().invoke(app, ["serve", "--host", "0.0.0.0"])
    assert res.exit_code != 0 and not seen
    assert "GVA_API_TOKEN" in str(res.exception)


def test_non_loopback_with_token_ok_and_token_not_printed(cli, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    app, seen = cli
    monkeypatch.setenv("GVA_API_TOKEN", "tok-123456")
    res = CliRunner().invoke(app, ["serve", "--host", "0.0.0.0", "--port", "9000"])
    assert res.exit_code == 0 and seen["port"] == 9000 and "tok-123456" not in res.output


@pytest.mark.parametrize("port", ["0", "65536", "-1", "abc"])
def test_bad_port_is_usage_error(cli, port: str) -> None:  # type: ignore[no-untyped-def]
    app, _ = cli
    assert CliRunner().invoke(app, ["serve", "--port", port]).exit_code == 2


def test_wildcard_cors_with_token_refused(cli, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    app, seen = cli
    monkeypatch.setenv("GVA_API_TOKEN", "t")
    res = CliRunner().invoke(app, ["serve", "--cors-origin", "*"])
    assert res.exit_code != 0 and not seen


def test_print_openapi_writes_json_and_does_not_serve(cli, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    app, seen = cli
    out = tmp_path / "openapi.json"
    assert CliRunner().invoke(app, ["serve", "--print-openapi", str(out)]).exit_code == 0
    assert '"/scans"' in out.read_text() and not seen
