"""Static web UI, security headers and generic error handling."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from gva.interfaces.api.app import create_app
from gva.interfaces.api.auth import ApiError
from gva.interfaces.api.static import StaticUI
from tests.interfaces.api.conftest import BASE_URL, Rig, asgi_request


def static_app(rig: Rig, root: Path) -> Any:
    return create_app(
        rig.settings,
        rig.runner,
        rig.engine,
        rig.db,
        rig.registry,  # type: ignore[arg-type]
        guard_factory=lambda s, a: None,
        static_dir=root,  # type: ignore[arg-type,return-value]
    )


def with_static(rig: Rig, root: Path) -> TestClient:
    return TestClient(static_app(rig, root), base_url=BASE_URL, raise_server_exceptions=False)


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


def test_page_and_client_routes_are_checked_on_every_load(rig: Rig, tmp_path: Path) -> None:
    root = build_ui(tmp_path)
    (root / "theme-init.js").write_text("// sets the theme")
    client = with_static(rig, root)
    for path in ("/", "/runs-view/abc", "/settings", "/theme-init.js"):
        res = client.get(path)
        assert res.status_code == 200, path
        assert res.headers["cache-control"] == "no-cache", path
        assert res.headers.get("etag") or res.headers.get("last-modified"), path


def test_hashed_assets_are_cached_for_good(rig: Rig, tmp_path: Path) -> None:
    res = with_static(rig, build_ui(tmp_path)).get("/assets/app.js")
    assert res.status_code == 200
    assert res.headers["cache-control"] == "public, max-age=31536000, immutable"


def test_a_rebuild_reaches_a_browser_that_loaded_the_old_page(rig: Rig, tmp_path: Path) -> None:
    root = build_ui(tmp_path)
    client = with_static(rig, root)
    first = client.get("/")
    (root / "index.html").write_text('<html><script src="/assets/app-new.js"></script></html>')
    (root / "assets" / "app-new.js").write_text("console.log(2)")
    again = client.get("/", headers={"If-None-Match": first.headers["etag"]})
    assert again.status_code == 200 and "app-new.js" in again.text


def test_misses_and_api_paths_carry_no_static_cache_policy(rig: Rig, tmp_path: Path) -> None:
    client = with_static(rig, build_ui(tmp_path))
    for path in ("/assets/missing.js", "/health", "/runs"):
        assert "immutable" not in client.get(path).headers.get("cache-control", ""), path


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("index.html", "no-cache"),
        ("theme-init.js", "no-cache"),
        ("assets/app.js", "public, max-age=31536000, immutable"),
        ("assets/deep/chunk.js", "public, max-age=31536000, immutable"),
        ("assets-lookalike.js", "no-cache"),
    ],
)
def test_cache_control_by_location(tmp_path: Path, path: str, expected: str) -> None:
    ui = StaticUI(build_ui(tmp_path))
    assert ui.cache_control(ui.root / path) == expected


def test_api_paths_not_shadowed(rig: Rig, tmp_path: Path) -> None:
    client = with_static(rig, build_ui(tmp_path))
    assert client.get("/runs/nope/unknown").json()["code"] == "not_found"
    assert client.get("/health").json()["status"] in ("ok", "degraded")


# httpx (and so the TestClient) removes ``..`` segments before sending, so these drive the
# code with the raw path, the way a hostile client speaking HTTP directly would.
RAW_TRAVERSALS = [
    "../secret.txt",
    "assets/../../secret.txt",
    "./../secret.txt",
    "assets/../../../etc/passwd",
    "/etc/passwd",
]


@pytest.mark.parametrize("path", RAW_TRAVERSALS)
async def test_static_ui_refuses_paths_that_leave_the_root(tmp_path: Path, path: str) -> None:
    ui = StaticUI(build_ui(tmp_path))
    assert ui._inside_root(path) is None
    try:
        response = await ui.serve(path)
    except ApiError as exc:
        assert exc.status == 404
    else:  # an extension-less miss falls back to the SPA shell, never to the file asked for
        assert Path(response.path).name == "index.html"  # type: ignore[attr-defined]


@pytest.mark.parametrize("path", ["/" + p.lstrip("/") for p in RAW_TRAVERSALS] + ["/assets/%2e%2e/%2e%2e/secret.txt"])
async def test_raw_traversal_over_http_blocked(rig: Rig, tmp_path: Path, path: str) -> None:
    res = await asgi_request(static_app(rig, build_ui(tmp_path)), "GET", path)
    assert b"top secret" not in res.body and b"root:" not in res.body


def test_encoded_traversal_blocked(rig: Rig, tmp_path: Path) -> None:
    client = with_static(rig, build_ui(tmp_path))
    for path in ("/%2e%2e/secret.txt", "/%2e%2e%2fsecret.txt", "/%252e%252e/secret.txt", "/%00", "//etc/passwd"):
        res = client.get(path)
        assert "top secret" not in res.text and "root:" not in res.text


def test_inside_root_resolves_real_files_only(tmp_path: Path) -> None:
    root = build_ui(tmp_path)
    ui = StaticUI(root)
    assert ui._inside_root("assets/app.js") == (root / "assets" / "app.js").resolve()
    assert ui._inside_root("assets") is None and ui._inside_root("bad\x00name") is None


def test_symlink_escape_blocked(rig: Rig, tmp_path: Path) -> None:
    root = build_ui(tmp_path)
    (root / "leak.txt").symlink_to(tmp_path / "secret.txt")
    assert "top secret" not in with_static(rig, root).get("/leak.txt").text


def test_security_headers_everywhere(rig: Rig) -> None:
    res = rig.client.get("/health")
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in res.headers["content-security-policy"]


def test_unknown_path_404_json(rig: Rig) -> None:
    for path in ("/nope", "/runs/x/unknown", "/v2/scans"):
        res = rig.client.get(path)
        assert res.status_code == 404 and res.json()["code"] == "not_found"


def test_wrong_method_is_json_error(rig: Rig) -> None:
    res = rig.client.post("/runs", json={})
    assert res.status_code == 405 and set(res.json()) == {"code", "detail"}


def test_unhandled_error_is_generic_500(rig: Rig) -> None:
    def boom() -> None:
        raise RuntimeError("secret /home/x")

    rig.registry.names = boom  # type: ignore[method-assign]
    res = rig.client.get("/tools")
    assert res.status_code == 500 and res.json() == {"code": "internal_error", "detail": "internal error"}
