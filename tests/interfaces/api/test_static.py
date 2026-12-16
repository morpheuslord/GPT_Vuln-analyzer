"""Static web UI, security headers and the OpenAPI document."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from gva.interfaces.api.app import create_app, export_openapi
from tests.interfaces.api.conftest import Rig


def with_static(rig: Rig, root: Path) -> TestClient:
    app = create_app(
        rig.settings, rig.runner, rig.engine, rig.db, rig.registry,  # type: ignore[arg-type]
        guard_factory=lambda s, a: None, static_dir=root,  # type: ignore[arg-type,return-value]
    )
    return TestClient(app, raise_server_exceptions=False)


def build_ui(tmp_path: Path) -> Path:
    root = tmp_path / "ui"
    (root / "assets").mkdir(parents=True)
    (root / "index.html").write_text("<html>SPA</html>")
    (root / "assets" / "app.js").write_text("console.log(1)")
    (tmp_path / "secret.txt").write_text("top secret")
    return root


def test_absent_ui_means_no_root_route(rig: Rig) -> None:
    assert rig.client.get("/").status_code == 404


def test_ui_served_with_spa_fallback(rig: Rig, tmp_path: Path) -> None:
    client = with_static(rig, build_ui(tmp_path))
    assert "SPA" in client.get("/").text
    assert client.get("/assets/app.js").text == "console.log(1)"
    assert "SPA" in client.get("/runs-view/abc").text
    assert client.get("/assets/missing.js").status_code == 404


def test_api_paths_not_shadowed(rig: Rig, tmp_path: Path) -> None:
    client = with_static(rig, build_ui(tmp_path))
    assert client.get("/runs/nope/unknown").json()["code"] == "not_found"
    assert client.get("/health").json()["status"] in ("ok", "degraded")


def test_traversal_blocked(rig: Rig, tmp_path: Path) -> None:
    client = with_static(rig, build_ui(tmp_path))
    for path in ("/../secret.txt", "/%2e%2e/secret.txt", "/%2e%2e%2fsecret.txt", "/assets/../../secret.txt", "/%00", "//etc/passwd"):
        res = client.get(path)
        assert "top secret" not in res.text and "root:" not in res.text


def test_symlink_escape_blocked(rig: Rig, tmp_path: Path) -> None:
    root = build_ui(tmp_path)
    (root / "leak.txt").symlink_to(tmp_path / "secret.txt")
    assert "top secret" not in with_static(rig, root).get("/leak.txt").text


def test_security_headers_everywhere(rig: Rig) -> None:
    res = rig.client.get("/health")
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in res.headers["content-security-policy"]


def test_openapi_lists_every_endpoint_and_error_shape(rig: Rig) -> None:
    doc = rig.client.get("/openapi.json").json()
    for path in ("/health", "/tools", "/scans", "/workflows/runs", "/runs", "/runs/{run_id}", "/runs/{run_id}/events", "/runs/{run_id}/findings", "/findings"):
        assert path in doc["paths"]
    assert "ErrorBody" in doc["components"]["schemas"]


def test_export_is_stable_sorted_json(rig: Rig) -> None:
    first, second = export_openapi(rig.app), export_openapi(rig.app)
    assert first == second and json.loads(first)["info"]["title"] == "GVA API"


def test_docs_endpoints_are_off(rig: Rig) -> None:
    assert rig.client.get("/docs").status_code == 404 and rig.client.get("/redoc").status_code == 404


def test_unhandled_error_is_generic_500(rig: Rig) -> None:
    def boom() -> None:
        raise RuntimeError("secret /home/x")

    rig.registry.names = boom  # type: ignore[method-assign]
    res = rig.client.get("/tools")
    assert res.status_code == 500 and res.json() == {"code": "internal_error", "detail": "internal error"}
