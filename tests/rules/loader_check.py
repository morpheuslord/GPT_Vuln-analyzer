"""Shared check for the loader tests: whatever a loader produced must go through the real compiler."""

from __future__ import annotations

from collections.abc import Iterable

from gva.rules.compiler import RuleCompiler
from gva.rules.fields import FieldCatalog
from gva.rules.model import RuleSkipped, RuleSpec


def assert_compiles(rules: Iterable[RuleSpec]) -> int:
    """Compile every rule against the bundled catalogue and return how many compiled.

    A rule may be skipped at the ``map`` stage (a field or log source the catalogue does not know yet), but a
    ``compile`` or ``parse`` skip means the loader handed over a detection pySigma or the backend refuses.
    """
    compiler = RuleCompiler(FieldCatalog.load())
    compiled = 0
    for spec in rules:
        try:
            compiler.compile(spec)
        except RuleSkipped as skip:
            assert skip.stage == "map", f"{spec.id} does not compile: {skip.stage}: {skip.reason}"
        else:
            compiled += 1
    return compiled
