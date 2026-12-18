"""``gva serve`` command, driven through the real root app."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest
import typer
from typer.testing import CliRunner

from gva.interfaces.cli import serve as serve_module
from gva.interfaces.cli.app import app as root_app
from tests.interfaces.api.conftest import FakeEngine, FakeRegistry, FakeRunner


@pytest.fixture
def seen(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, Any]:
    """Patch everything ``gva serve`` builds; record what uvicorn would have been asked to do."""
    calls: dict[str, Any] = {}
    runner = FakeRunner()
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("GVA_API_TOKEN", raising=False)
    monkeypatch.setattr("gva.interfaces.cli.app.build_runner", lambda settings: runner)
    monkeypatch.setattr("gva.workflow.engine.WorkflowEngine", lambda settings, r, **kwargs: FakeEngine(runner))
    monkeypatch.setattr("gva.store.findings_db.FindingsDB", lambda path: object())
    monkeypatch.setattr("gva.core.tool.registry", FakeRegistry())
    monkeypatch.setattr("uvicorn.run", lambda app, host, port: calls.update(host=host, port=port))
    return calls


def invoke(*args: str) -> Any:
    return CliRunner().invoke(root_app, list(args))


def test_serve_is_registered_on_the_root_app_once() -> None:
    names = [command.name for command in root_app.registered_commands]
    assert names.count("serve") == 1
    serve_module.register(root_app)  # what main() does again through the gva.cli entry point
    assert [command.name for command in root_app.registered_commands].count("serve") == 1


def test_register_adds_serve_to_a_fresh_app() -> None:
    app = typer.Typer()
    serve_module.register(app)
    assert [command.name for command in app.registered_commands] == ["serve"]


def test_defaults_bind_loopback_8000(seen: dict[str, Any]) -> None:
    assert invoke("serve").exit_code == 0
    assert seen == {"host": "127.0.0.1", "port": 8000}


def test_ipv6_loopback_passed_to_uvicorn_without_brackets(seen: dict[str, Any]) -> None:
    assert invoke("serve", "--host", "[::1]").exit_code == 0
    assert seen["host"] == "::1"


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "10.0.0.5", "example.com"])
def test_non_loopback_without_token_exit_2_clear_message(seen: dict[str, Any], host: str) -> None:
    res = invoke("serve", "--host", host)
    assert res.exit_code == 2 and not seen
    assert "GVA_API_TOKEN" in res.output


def test_non_loopback_with_token_ok_and_token_not_printed(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GVA_API_TOKEN", "tok-123456")
    res = invoke("serve", "--host", "0.0.0.0", "--port", "9000")
    assert res.exit_code == 0 and seen == {"host": "0.0.0.0", "port": 9000}
    assert "tok-123456" not in res.output


@pytest.mark.parametrize("port", ["0", "65536", "-1", "abc", "99999999999999999999"])
def test_bad_port_is_usage_error(seen: dict[str, Any], port: str) -> None:
    assert invoke("serve", "--port", port).exit_code == 2 and not seen


def test_wildcard_cors_with_token_refused(seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GVA_API_TOKEN", "t")
    res = invoke("serve", "--cors-origin", "*")
    assert res.exit_code == 2 and not seen and "CORS" in res.output


def test_missing_web_extra_gives_install_hint(seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "uvicorn", None)  # makes `import uvicorn` fail
    res = invoke("serve")
    assert res.exit_code == 2 and not seen
    assert serve_module.WEB_HINT in res.output


def test_print_openapi_writes_json_and_does_not_serve(seen: dict[str, Any], tmp_path: Path) -> None:
    out = tmp_path / "openapi.json"
    assert invoke("serve", "--print-openapi", str(out)).exit_code == 0
    assert '"/scans"' in out.read_text(encoding="utf-8") and not seen


def test_startup_lines_go_to_stderr_and_name_the_event_stream(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GVA_API_TOKEN", "tok-123456")
    res = invoke("serve", "--host", "::", "--port", "9001")
    assert res.exit_code == 0
    assert "GVA API listening on http://[::]:9001/" in res.stderr
    assert "GET /runs/{id}/events" in res.stderr
    assert res.stdout == ""
    assert "tok-123456" not in res.stderr


def test_startup_lines_mention_the_web_ui_only_when_built() -> None:
    with_ui = serve_module.startup_lines("127.0.0.1", 8000, web_ui=True)
    without = serve_module.startup_lines("127.0.0.1", 8000, web_ui=False)
    assert any(line.startswith("Web UI: http://127.0.0.1:8000/") for line in with_ui)
    assert not any(line.startswith("Web UI") for line in without)


def test_print_openapi_prints_no_startup_lines(seen: dict[str, Any], tmp_path: Path) -> None:
    res = invoke("serve", "--print-openapi", str(tmp_path / "o.json"))
    assert res.exit_code == 0 and "listening" not in res.output
