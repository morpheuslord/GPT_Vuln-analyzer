"""Export the REST API's wire models as one JSON Schema document for the web UI.

The SPA keeps hand-written TypeScript types in ``web/src/api/contract.ts`` and validates
scope drafts against ``web/src/api/contract.schema.json``. Both are checked against the
Pydantic models by ``tests/interfaces/web/test_contract.py``, so a change to
``gva.interfaces.api.schemas`` that the UI has not caught up with fails the test suite.

Regenerate the JSON after changing the API models::

    uv run python -m gva.interfaces.web.contract web/src/api/contract.schema.json
"""

from __future__ import annotations

import inspect
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType
from typing import Any

from pydantic import BaseModel
from pydantic.json_schema import models_json_schema

from gva.core.run import RunEvent
from gva.interfaces.api import schemas as api_schemas


class ContractExporter:
    """Builds the JSON Schema of every API model the web UI depends on.

    The roots are the public models *defined* in the schemas module (not the ones it only
    imports, such as ``Finding`` or ``Scope``; those arrive through ``$defs`` references)
    plus any extra models the UI reads directly, such as the ``RunEvent`` frames of the
    SSE stream.
    """

    def __init__(
        self,
        module: ModuleType = api_schemas,
        extra: Sequence[type[BaseModel]] = (RunEvent,),
    ) -> None:
        self._module = module
        self._extra = tuple(extra)

    def models(self) -> list[type[BaseModel]]:
        """The root models, sorted by name so the output never depends on import order."""
        defined = [
            obj
            for name, obj in vars(self._module).items()
            if not name.startswith("_")
            and inspect.isclass(obj)
            and issubclass(obj, BaseModel)
            and obj.__module__ == self._module.__name__
        ]
        roots = {model.__name__: model for model in [*defined, *self._extra]}
        return [roots[name] for name in sorted(roots)]

    def schema(self) -> dict[str, Any]:
        """One document whose ``$defs`` hold every root model and everything they reference.

        Serialization mode is used because the UI reads responses; request bodies share the
        same field names, and secrets (``SecretStr``) appear as write-only strings.
        """
        _, document = models_json_schema(
            [(model, "serialization") for model in self.models()],
            ref_template="#/$defs/{model}",
            title="GVA REST API contract",
        )
        return document

    def render(self) -> str:
        """The schema as stable, diff-friendly JSON text."""
        return json.dumps(self.schema(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"

    def write(self, path: Path) -> bool:
        """Write the schema to ``path``. Returns True when the file's content changed."""
        text = self.render()
        if path.is_file() and path.read_text(encoding="utf-8") == text:
            return False
        path.write_text(text, encoding="utf-8")
        return True

    def is_current(self, path: Path) -> bool:
        """True when ``path`` holds exactly what ``write`` would put there."""
        return path.is_file() and path.read_text(encoding="utf-8") == self.render()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.stderr.write("usage: python -m gva.interfaces.web.contract OUTPUT.json\n")
        raise SystemExit(2)
    target = Path(sys.argv[1])
    changed = ContractExporter().write(target)
    sys.stdout.write(f"{'updated' if changed else 'unchanged'}: {target}\n")
