"""The web UI's view of the API contract must match the Pydantic models exactly."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from enum import StrEnum
from pathlib import Path
from types import ModuleType

import pytest
from pydantic import BaseModel, SecretStr

from gva.core.run import RunEvent
from gva.interfaces.api import schemas
from gva.interfaces.web.contract import ContractExporter

REPO = Path(__file__).resolve().parents[3]
SCHEMA_FILE = REPO / "web" / "src" / "api" / "contract.schema.json"
TS_FILE = REPO / "web" / "src" / "api" / "contract.ts"
REGENERATE = "uv run python -m gva.interfaces.web.contract web/src/api/contract.schema.json"


def _fake_module() -> ModuleType:
    """A schemas-like module holding one real model plus things that must be ignored."""
    module = ModuleType("fake_schemas")

    class Public(BaseModel):
        name: str
        secret: SecretStr | None = None

    class _Private(BaseModel):
        hidden: int

    class Colour(StrEnum):
        RED = "red"

    def helper() -> None:  # pragma: no cover - only its presence matters
        return None

    for obj in (Public, _Private):
        obj.__module__ = module.__name__
    module.Public = Public  # type: ignore[attr-defined]
    module._Private = _Private  # type: ignore[attr-defined]
    module.Colour = Colour  # type: ignore[attr-defined]
    module.helper = helper  # type: ignore[attr-defined]
    module.CONSTANT = 3  # type: ignore[attr-defined]
    module.Imported = RunEvent  # type: ignore[attr-defined]  # defined elsewhere, so not a root
    return module


# --- exporter -----------------------------------------------------------------------------


def test_models_are_sorted_and_include_run_event() -> None:
    names = [model.__name__ for model in ContractExporter().models()]
    assert names == sorted(names)
    assert "RunEvent" in names
    for expected in ("ErrorBody", "ToolInfo", "ScanRequest", "WorkflowRunRequest", "RunStatus", "FindingsPage"):
        assert expected in names


def test_schema_has_a_def_per_model() -> None:
    exporter = ContractExporter()
    defs = exporter.schema()["$defs"]
    for model in exporter.models():
        assert model.__name__ in defs


def test_imported_models_are_not_roots_but_appear_in_defs() -> None:
    exporter = ContractExporter()
    roots = {model.__name__ for model in exporter.models()}
    assert "Finding" not in roots
    assert "Scope" not in roots
    defs = exporter.schema()["$defs"]
    assert "Finding" in defs
    assert "Scope" in defs


def test_private_and_non_model_names_are_ignored() -> None:
    exporter = ContractExporter(module=_fake_module(), extra=())
    assert [model.__name__ for model in exporter.models()] == ["Public"]


def test_extra_models_join_the_roots_once() -> None:
    exporter = ContractExporter(module=_fake_module(), extra=(RunEvent, RunEvent))
    assert [model.__name__ for model in exporter.models()] == ["Public", "RunEvent"]


def test_module_with_no_models_still_exports_extras() -> None:
    exporter = ContractExporter(module=ModuleType("empty"), extra=(RunEvent,))
    assert "RunEvent" in exporter.schema()["$defs"]


def test_secret_fields_are_write_only_strings() -> None:
    defs = ContractExporter().schema()["$defs"]
    options = defs["ScanRequest"]["properties"]["mfa_token"]["anyOf"]
    secret = next(option for option in options if option.get("type") == "string")
    assert secret["writeOnly"] is True
    assert "default" not in secret


def test_schema_is_deterministic() -> None:
    assert ContractExporter().render() == ContractExporter().render()


def test_render_ends_with_newline_and_is_valid_json() -> None:
    text = ContractExporter().render()
    assert text.endswith("}\n")
    assert json.loads(text)["title"] == "GVA REST API contract"


def test_write_reports_change_then_no_change(tmp_path: Path) -> None:
    target = tmp_path / "contract.schema.json"
    exporter = ContractExporter()
    assert exporter.write(target) is True
    assert exporter.write(target) is False
    target.write_text("{}", encoding="utf-8")
    assert exporter.write(target) is True


def test_is_current_false_for_missing_or_stale(tmp_path: Path) -> None:
    exporter = ContractExporter()
    target = tmp_path / "contract.schema.json"
    assert exporter.is_current(target) is False
    target.write_text("not json", encoding="utf-8")
    assert exporter.is_current(target) is False
    exporter.write(target)
    assert exporter.is_current(target) is True


def test_is_current_false_for_a_directory(tmp_path: Path) -> None:
    assert ContractExporter().is_current(tmp_path) is False


def test_unwritable_path_raises_oserror(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        ContractExporter().write(tmp_path)  # a directory cannot be written as a file


def test_cli_entry_writes_file(tmp_path: Path) -> None:
    target = tmp_path / "out.json"
    result = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [sys.executable, "-m", "gva.interfaces.web.contract", str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("updated:")
    assert ContractExporter().is_current(target)


def test_cli_entry_without_argument_is_a_usage_error() -> None:
    result = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [sys.executable, "-m", "gva.interfaces.web.contract"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert "usage" in result.stderr


# --- committed files stay in step with the models -----------------------------------------


def test_committed_schema_is_current() -> None:
    assert ContractExporter().is_current(SCHEMA_FILE), f"API models changed; run: {REGENERATE}"


class TypeScriptContract:
    """Reads the interfaces and string/number unions out of web/src/api/contract.ts."""

    INTERFACE = re.compile(r"export interface (\w+) \{(.*?)\n\}", re.DOTALL)
    FIELD = re.compile(r"^\s{2}(\w+)(\?)?:", re.MULTILINE)
    UNION = re.compile(r"export type (\w+) =(.*?);", re.DOTALL)
    LITERAL = re.compile(r'"([^"]*)"|\b(\d+)\b')

    def __init__(self, text: str) -> None:
        self.interfaces = {
            name: {field: optional == "?" for field, optional in self.FIELD.findall(body)}
            for name, body in self.INTERFACE.findall(text)
        }
        self.unions: dict[str, list[str | int]] = {}
        for name, body in self.UNION.findall(text):
            self.unions[name] = [text if text else int(number) for text, number in self.LITERAL.findall(body)]


@pytest.fixture(scope="module")
def ts() -> TypeScriptContract:
    return TypeScriptContract(TS_FILE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def defs() -> dict[str, dict]:
    return ContractExporter().schema()["$defs"]


def test_every_model_with_fields_has_an_interface(ts: TypeScriptContract, defs: dict[str, dict]) -> None:
    missing = [name for name, d in defs.items() if d.get("properties") and name not in ts.interfaces]
    assert missing == [], f"add these interfaces to {TS_FILE.name}: {missing}"


def test_interface_fields_and_optionality_match(ts: TypeScriptContract, defs: dict[str, dict]) -> None:
    problems = []
    for name, d in defs.items():
        if not d.get("properties") or name not in ts.interfaces:
            continue
        required = set(d.get("required", []))
        expected = {field: field not in required for field in d["properties"]}
        if ts.interfaces[name] != expected:
            problems.append(f"{name}: schema {expected} != ts {ts.interfaces[name]}")
    assert problems == []


def test_enums_match(ts: TypeScriptContract, defs: dict[str, dict]) -> None:
    for name, d in defs.items():
        if "enum" in d:
            assert sorted(map(str, ts.unions[name])) == sorted(map(str, d["enum"])), name


def test_inline_literal_unions_match(ts: TypeScriptContract, defs: dict[str, dict]) -> None:
    assert ts.unions["RunState"] == defs["RunStatus"]["properties"]["state"]["enum"]
    assert ts.unions["RunKind"] == defs["RunStatus"]["properties"]["kind"]["enum"]
    assert ts.unions["EventKind"] == defs["RunEvent"]["properties"]["kind"]["enum"]
    diff = next(o for o in defs["FindingsPage"]["properties"]["diff"]["anyOf"] if "enum" in o)
    assert ts.unions["DiffFilter"] == diff["enum"]


def test_health_status_values_match(defs: dict[str, dict]) -> None:
    text = TS_FILE.read_text(encoding="utf-8")
    statuses = defs["HealthStatus"]["properties"]["status"]["enum"]
    assert 'status: "ok" | "degraded";' in text
    assert statuses == ["ok", "degraded"]


def test_schemas_module_is_what_the_exporter_reads() -> None:
    assert ContractExporter()._module is schemas
