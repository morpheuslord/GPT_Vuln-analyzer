"""The published OpenAPI document: endpoints, bearer scheme, secrets, and the docs snapshot."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pytest

from gva.interfaces.api.app import export_openapi
from tests.interfaces.api.conftest import TOKEN, Rig

SNAPSHOT = Path(__file__).resolve().parents[3] / "docs" / "interfaces" / "openapi.json"
REGENERATE = "regenerate it with `gva serve --print-openapi docs/interfaces/openapi.json`"
ENDPOINTS = (
    "/health",
    "/tools",
    "/scans",
    "/workflows/runs",
    "/runs",
    "/runs/{run_id}",
    "/runs/{run_id}/events",
    "/runs/{run_id}/findings",
    "/findings",
)


def comparable(text: str) -> dict[str, Any]:
    """The document without its version, which changes with every commit (hatch-vcs)."""
    doc: dict[str, Any] = json.loads(text)
    doc.get("info", {}).pop("version", None)
    return doc


def test_openapi_lists_every_endpoint_and_error_shape(rig: Rig) -> None:
    doc = rig.client.get("/openapi.json").json()
    for path in ENDPOINTS:
        assert path in doc["paths"], path
    assert "ErrorBody" in doc["components"]["schemas"]


def test_openapi_documents_bearer_scheme(rig: Rig) -> None:
    doc = rig.client.get("/openapi.json").json()
    assert doc["components"]["securitySchemes"]["bearerAuth"] == {
        "type": "http",
        "scheme": "bearer",
        "description": doc["components"]["securitySchemes"]["bearerAuth"]["description"],
    }
    assert {"bearerAuth": []} in doc["security"]
    assert doc["paths"]["/health"]["get"]["security"] == []


def test_openapi_is_the_same_with_or_without_a_token(rig_factory) -> None:  # type: ignore[no-untyped-def]
    open_rig, locked_rig = rig_factory(), rig_factory(TOKEN)
    assert comparable(export_openapi(open_rig.app)) == comparable(export_openapi(locked_rig.app))


def test_export_is_stable_sorted_json(rig: Rig) -> None:
    first, second = export_openapi(rig.app), export_openapi(rig.app)
    assert first == second and json.loads(first)["info"]["title"] == "GVA API"
    assert first.endswith("}\n")


def test_docs_endpoints_are_off(rig: Rig) -> None:
    assert rig.client.get("/docs").status_code == 404 and rig.client.get("/redoc").status_code == 404


def test_token_never_in_openapi_or_logs(rig_factory, caplog) -> None:  # type: ignore[no-untyped-def]
    caplog.set_level(logging.DEBUG)
    rig = rig_factory(TOKEN)
    text = rig.client.get("/openapi.json", headers=rig.headers).text
    rig.client.get("/tools", headers={"Authorization": "Bearer wrong"})
    rig.client.get("/tools", headers=rig.headers)
    assert TOKEN not in text and TOKEN not in export_openapi(rig.app) and TOKEN not in caplog.text


def test_openapi_snapshot_matches_docs_file(rig: Rig) -> None:
    if not SNAPSHOT.is_file():
        pytest.fail(f"{SNAPSHOT} is missing; {REGENERATE}")
    assert comparable(export_openapi(rig.app)) == comparable(SNAPSHOT.read_text(encoding="utf-8")), (
        f"the API changed but docs/interfaces/openapi.json did not; {REGENERATE}"
    )
