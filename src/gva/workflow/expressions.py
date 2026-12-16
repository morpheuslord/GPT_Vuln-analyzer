"""``${{ ... }}`` expressions: JMESPath over the run context, never Python.

A value that is exactly one expression keeps its JSON type (a list stays a list). An
expression inside a longer string is turned into text. Values that come out of a tool are
data: they are never scanned for ``${{`` again, so a hostile banner cannot inject a query.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Collection, Mapping
from functools import lru_cache
from typing import Any

import jmespath
from jmespath.exceptions import JMESPathError

from gva.errors import ConfigError

_EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_WHOLE = re.compile(r"\s*\$\{\{(.*?)\}\}\s*", re.DOTALL)
_MAX_EXPRESSION_CHARS = 2000
# Text values that mean "no" when a flag arrives as a string (for example from `--input flag=false`).
_FALSE_WORDS = frozenset({"", "false", "0", "no", "off", "none", "null"})

ALL_STEPS = "*"


@lru_cache(maxsize=1024)
def _compile(source: str) -> Any:
    if len(source) > _MAX_EXPRESSION_CHARS:
        raise ConfigError(f"expression is longer than {_MAX_EXPRESSION_CHARS} characters")
    try:
        return jmespath.compile(source.strip())
    except (JMESPathError, ValueError, TypeError) as exc:
        raise ConfigError(f"bad expression {source.strip()!r}: {exc}") from exc


class ExpressionEvaluator:
    """Resolves ``${{ }}`` expressions in step inputs, ``for_each`` and ``when``."""

    def __init__(self, env_allowlist: Collection[str] = (), environ: Mapping[str, str] | None = None) -> None:
        """``env_allowlist`` names the only environment variables ``env.NAME`` can read."""
        source = os.environ if environ is None else environ
        self._env = {name: source[name] for name in env_allowlist if name in source}

    @staticmethod
    def is_expression(text: str) -> bool:
        """True when the string contains at least one ``${{ }}`` marker."""
        return "${{" in text

    def evaluate(self, value: Any, context: Mapping[str, Any]) -> Any:
        """Resolve expressions in a string, list or dict (recursively). Other values pass through."""
        scope = {**context, "env": self._env}
        try:
            return self._walk(value, scope)
        except RecursionError as exc:
            raise ConfigError("expression value is nested too deeply") from exc

    def evaluate_flag(self, value: str | bool, context: Mapping[str, Any]) -> bool:
        """Evaluate a ``when`` value to a yes/no. Text such as ``"false"`` or ``"0"`` counts as no."""
        result = self.evaluate_source(value, context) if isinstance(value, str) else value
        if isinstance(result, str):
            return result.strip().lower() not in _FALSE_WORDS
        return bool(result)

    def evaluate_source(self, text: str, context: Mapping[str, Any]) -> Any:
        """Evaluate a ``for_each``/``when`` string, with or without the ``${{ }}`` wrapper."""
        if self.is_expression(text):
            return self.evaluate(text, context)
        return _compile(text).search({**context, "env": self._env})

    def references(self, value: Any, bare: bool = False) -> set[str]:
        """Step IDs mentioned as ``steps.<id>`` (``"*"`` when ``steps`` is used without an ID)."""
        found: set[str] = set()
        for source in self._sources(value, bare=bare):
            self._collect_steps(_compile(source).parsed, found)
        return found

    def validate(self, value: Any, bare: bool = False) -> None:
        """Compile every expression in a value so syntax errors surface before anything runs."""
        for source in self._sources(value, bare=bare):
            _compile(source)

    def _sources(self, value: Any, bare: bool = False) -> list[str]:
        if isinstance(value, str):
            if bare and not self.is_expression(value):
                return [value]
            return self._split(value)[1]
        if isinstance(value, list):
            return [s for item in value for s in self._sources(item)]
        if isinstance(value, dict):
            return [s for item in value.values() for s in self._sources(item)]
        return []

    def _split(self, text: str) -> tuple[list[str], list[str]]:
        """Return (literal pieces, expression sources); refuse an unterminated marker."""
        literals = _EXPRESSION.split(text)[0::2]
        if any("${{" in piece for piece in literals):
            raise ConfigError(f"unterminated or nested '${{{{' in {text[:80]!r}")
        return literals, _EXPRESSION.findall(text)

    def _walk(self, value: Any, scope: Mapping[str, Any]) -> Any:
        if isinstance(value, str):
            return self._resolve_string(value, scope)
        if isinstance(value, list):
            return [self._walk(item, scope) for item in value]
        if isinstance(value, dict):
            return {key: self._walk(item, scope) for key, item in value.items()}
        return value

    def _resolve_string(self, text: str, scope: Mapping[str, Any]) -> Any:
        if not self.is_expression(text):
            return text
        literals, sources = self._split(text)
        whole = _WHOLE.fullmatch(text)
        if whole and len(sources) == 1:
            return _compile(sources[0]).search(scope)
        out = [literals[0]]
        for source, literal in zip(sources, literals[1:], strict=True):
            out.append(self._as_text(_compile(source).search(scope)))
            out.append(literal)
        return "".join(out)

    @staticmethod
    def _as_text(value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, str):
            return value
        try:
            return json.dumps(value, sort_keys=True, default=str)
        except (TypeError, ValueError):
            return str(value)

    def _collect_steps(self, node: Any, found: set[str]) -> None:
        if not isinstance(node, dict):
            return
        chain = self._leading_fields(node)
        if chain and chain[0] == "steps":
            found.add(chain[1] if len(chain) > 1 else ALL_STEPS)
        for child in node.get("children", []):
            if isinstance(child, dict):
                self._collect_steps(child, found)

    def _leading_fields(self, node: dict[str, Any]) -> list[str]:
        """Field names at the start of a dotted chain such as ``steps.a.output``."""
        if node.get("type") == "field":
            return [node["value"]]
        if node.get("type") == "subexpression":
            left, right = node["children"]
            chain = self._leading_fields(left)
            if chain and right.get("type") == "field":
                return [*chain, right["value"]]
            return chain
        if node.get("type") in {"index_expression", "projection", "filter_projection", "value_projection"}:
            children = node.get("children", [])
            return self._leading_fields(children[0]) if children and isinstance(children[0], dict) else []
        return []
