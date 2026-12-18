"""Per-tool scenario catalogs.

To plug a new tool into the corpora, add a module here with one ``ToolCatalog``
subclass (or just drop hand-made ``tests/fixtures/corpora/<corpus>/<tool>.json`` files).
"""

import importlib
import pkgutil
from typing import ClassVar, NamedTuple

from gva.core.evidence import Severity


class Scenario(NamedTuple):
    """One detection rule with a vulnerable value, a patched value and a benign look-alike."""

    key: str
    rule_id: str
    title: str
    severity: Severity
    kind: str
    vulnerable: str
    patched: str
    decoy: str
    # Attacker-controlled text that comes with the decisive fact; "{v}" is replaced by the value.
    banner: str


class ToolCatalog:
    """Base class: a tool name, a subject and a table of scenarios."""

    tool: ClassVar[str]
    subject: ClassVar[str]
    scope_hosts: ClassVar[list[str]] = ["*.example.com", "example.com", "192.0.2.0/24"]
    rows: ClassVar[list[tuple]] = []

    def scenarios(self) -> list[Scenario]:
        return [Scenario(*row) for row in self.rows]


class CatalogRegistry:
    """Finds every ToolCatalog subclass defined in a module of this package."""

    @staticmethod
    def discover() -> dict[str, ToolCatalog]:
        for info in pkgutil.iter_modules(__path__):
            importlib.import_module(f"{__name__}.{info.name}")
        return {cls.tool: cls() for cls in ToolCatalog.__subclasses__() if getattr(cls, "tool", None)}
