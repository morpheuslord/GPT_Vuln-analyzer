"""Reads GVA-native rules: the ``RuleSpec`` fields written as JSON or YAML with a ``gva: 1`` marker.

The file supplies ``id`` (the rule's own id, without the source prefix) and everything in
``RuleSpec`` except ``local_id`` and ``provenance``, which the loader fills in from where the file lives.
"""

from __future__ import annotations

import json
import re
from typing import Any, ClassVar

from pydantic import ValidationError

from gva.core.evidence import Severity
from gva.errors import ConfigError
from gva.ingest.mapping import YamlGuard
from gva.rules.loaders.base import RuleLoader
from gva.rules.model import LoadResult, Provenance, RuleFormat, RuleSpec

__all__ = ["NativeLoader"]


class NativeLoader(RuleLoader):
    """One rule per file, or a list of rules, each marked ``gva: 1``."""

    format = RuleFormat.NATIVE
    suffixes = (".json", ".yml", ".yaml")

    VERSION: ClassVar[int] = 1
    MARKER: ClassVar[re.Pattern[str]] = re.compile(r"""(?:^|[{,\s])["']?gva["']?\s*:\s*1(?![\w.])""")
    # Keys a rule file may not set: the loader owns them.
    LOADER_KEYS: ClassVar[frozenset[str]] = frozenset({"local_id", "provenance"})

    def sniff(self, text: str) -> bool:
        return self.MARKER.search(text) is not None

    def parse(self, text: str, where: str, provenance: Provenance) -> LoadResult:
        result = LoadResult()
        try:
            document = self._read(text, where)
        except (ConfigError, ValueError, RecursionError) as exc:
            result.skip(where, "parse", str(exc))
            return result
        entries = document if isinstance(document, list) else [document]
        if not entries or len(entries) > 1000:
            result.skip(where, "parse", "a rule file holds between 1 and 1000 rules")
            return result
        for position, entry in enumerate(entries):
            label = entry.get("id") if isinstance(entry, dict) else None
            try:
                result.rules.append(self._spec(entry, provenance))
            except (ValueError, TypeError) as exc:  # pydantic's ValidationError is a ValueError
                reason = self._explain(exc)
                result.skip(where, "parse", reason, rule_id=str(label)[:160] if label else f"#{position}")
        return result

    def _read(self, text: str, where: str) -> Any:
        if text.lstrip()[:1] in ("{", "["):
            try:
                return json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{where}: not valid JSON ({str(exc)[:120]})") from None
        return YamlGuard.load(text, where)

    def _spec(self, entry: Any, provenance: Provenance) -> RuleSpec:
        if not isinstance(entry, dict):
            raise ValueError("a native rule must be a mapping")
        data = dict(entry)
        marker = data.pop("gva", None)
        if isinstance(marker, bool) or marker != self.VERSION:
            raise ValueError(f"a native rule needs the marker gva: {self.VERSION}")
        local_id = data.pop("id", None)
        if not isinstance(local_id, str) or not local_id.strip():
            raise ValueError("a native rule needs an id")
        forbidden = self.LOADER_KEYS & data.keys()
        if forbidden:
            raise ValueError(f"{sorted(forbidden)[0]} is set by the loader, not in the rule file")
        unknown = data.keys() - set(RuleSpec.model_fields)
        if unknown:
            raise ValueError(f"unknown key {sorted(map(str, unknown))[0]!r}")
        if isinstance(data.get("level"), str):
            data["level"] = Severity.parse(data["level"])
        local_id = local_id.strip()
        return RuleSpec.model_validate(
            {
                **data,
                "id": RuleSpec.full_id(provenance.source_id, local_id),
                "local_id": local_id,
                "provenance": provenance,
            }
        )

    @staticmethod
    def _explain(exc: Exception) -> str:
        """The first problem pydantic found, as 'field: message'; other errors as they are."""
        if isinstance(exc, ValidationError):
            first = exc.errors()[0]
            where = ".".join(str(part) for part in first["loc"])
            return f"invalid rule: {where}: {first['msg']}"[:500]
        return str(exc)
