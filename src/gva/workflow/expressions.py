"""``${{ ... }}`` expressions: JMESPath over the run context, never Python.

A value that is exactly one expression keeps its JSON type (a list stays a list). An
expression inside a longer string is turned into text. Values that come out of a tool are
data: they are never scanned for ``${{`` again, so a hostile banner cannot inject a query.
"""

from __future__ import annotations

import json
import os
from collections.abc import Collection, Mapping
from functools import lru_cache
from typing import Any

# jmespath ships no type hints and no stubs package is installed, so mypy is told to accept it.
import jmespath  # type: ignore[import-untyped]
from jmespath.exceptions import JMESPathError  # type: ignore[import-untyped]

from gva.errors import ConfigError

_OPEN, _CLOSE = "${{", "}}"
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
    except RecursionError:
        raise ConfigError(f"expression {source.strip()[:80]!r} is nested too deeply") from None
    except (JMESPathError, ValueError, TypeError) as exc:
        raise ConfigError(f"bad expression {source.strip()[:200]!r}: {exc}") from exc


def _search(source: str, data: Mapping[str, Any]) -> Any:
    """Run one compiled query. Type errors at run time (``length(`5`)``) become ``ConfigError``."""
    try:
        return _compile(source).search(data)
    except RecursionError:
        raise ConfigError(f"expression {source.strip()[:80]!r} is nested too deeply") from None
    except (JMESPathError, ValueError, TypeError) as exc:
        raise ConfigError(f"expression {source.strip()[:200]!r} failed: {exc}") from exc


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
        return _search(text, {**context, "env": self._env})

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

    @staticmethod
    def _split(text: str) -> tuple[list[str], list[str]]:
        """Return (literal pieces, expression sources); refuse an unterminated or nested marker.

        A plain left-to-right scan, so the time is linear in the text length whatever it holds
        (a regex with a lazy ``.*?`` goes quadratic on text full of unclosed markers).
        """
        literals: list[str] = []
        sources: list[str] = []
        position = 0
        while (start := text.find(_OPEN, position)) != -1:
            end = text.find(_CLOSE, start + len(_OPEN))
            nested = text.find(_OPEN, start + len(_OPEN))
            if end == -1 or (nested != -1 and nested < end):
                raise ConfigError(f"unterminated or nested '${{{{' in {text[:80]!r}")
            literals.append(text[position:start])
            sources.append(text[start + len(_OPEN) : end])
            position = end + len(_CLOSE)
        literals.append(text[position:])
        return literals, sources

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
        if len(sources) == 1 and not literals[0].strip() and not literals[1].strip():
            return _search(sources[0], scope)
        out = [literals[0]]
        for source, literal in zip(sources, literals[1:], strict=True):
            out.append(self._as_text(_search(source, scope)))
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
        is_chain = node.get("type") == "subexpression"
        for child in node.get("children", []):
            # Inside a dotted chain a bare field is just one name of the chain,
            # already read above, so ``steps.a`` must not count as a lone
            # ``steps`` (which would mean "every step").
            if isinstance(child, dict) and not (is_chain and child.get("type") == "field"):
                self._collect_steps(child, found)

    def _leading_fields(self, node: dict[str, Any]) -> list[str]:
        """Field names at the start of a dotted chain such as ``steps.a.output``."""
        if node.get("type") == "field":
            return [node["value"]]
        if node.get("type") == "subexpression":
            # Older jmespath nests a dotted chain as pairs; newer releases
            # flatten it into one node with every part as a child. Walk the
            # children in order and stop at the first part that is not a
            # plain field name.
            children = [c for c in node.get("children", []) if isinstance(c, dict)]
            if not children:
                return []
            chain = self._leading_fields(children[0])
            for child in children[1:]:
                if not chain or child.get("type") != "field":
                    break
                chain = [*chain, child["value"]]
            return chain
        if node.get("type") in {"index_expression", "projection", "filter_projection", "value_projection"}:
            children = node.get("children", [])
            return self._leading_fields(children[0]) if children and isinstance(children[0], dict) else []
        return []
