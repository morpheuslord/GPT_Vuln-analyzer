"""Builds the step graph from ``needs`` plus ``steps.<id>`` references, and orders it."""

from __future__ import annotations

from typing import TYPE_CHECKING

from gva.errors import ConfigError
from gva.workflow.expressions import ALL_STEPS, ExpressionEvaluator

if TYPE_CHECKING:
    from gva.workflow.schema import Step, Workflow


class DagPlanner:
    """Works out which step waits for which, and rejects cycles and dangling references."""

    def __init__(self, workflow: Workflow, evaluator: ExpressionEvaluator) -> None:
        self._steps: dict[str, Step] = {step.id: step for step in workflow.steps}
        self._order = [step.id for step in workflow.steps]
        self._evaluator = evaluator
        self._deps = self._build()

    def dependencies(self) -> dict[str, set[str]]:
        """Step ID -> the step IDs it must wait for (explicit and implicit)."""
        return {step_id: set(deps) for step_id, deps in self._deps.items()}

    def layers(self) -> list[list[str]]:
        """Steps grouped so every step comes after all of its dependencies; raises on a cycle."""
        remaining = {step_id: set(deps) for step_id, deps in self._deps.items()}
        layers: list[list[str]] = []
        while remaining:
            ready = [step_id for step_id in self._order if step_id in remaining and not remaining[step_id]]
            if not ready:
                raise ConfigError(f"dependency cycle: {' -> '.join(self._find_cycle(remaining))}")
            layers.append(ready)
            for step_id in ready:
                del remaining[step_id]
            for deps in remaining.values():
                deps.difference_update(ready)
        return layers

    def ancestors(self, step_id: str) -> set[str]:
        """Every step this one depends on, directly or through others."""
        seen: set[str] = set()
        stack = list(self._deps[step_id])
        while stack:
            current = stack.pop()
            if current not in seen:
                seen.add(current)
                stack.extend(self._deps[current])
        return seen

    def _build(self) -> dict[str, set[str]]:
        deps: dict[str, set[str]] = {}
        for step_id, step in self._steps.items():
            found = set(step.needs)
            for value, bare in ((step.with_, False), (step.for_each, True), (step.when, True)):
                if value is None:
                    continue
                self._evaluator.validate(value, bare=bare)
                found |= self._evaluator.references(value, bare=bare)
            if ALL_STEPS in found:
                found.discard(ALL_STEPS)
                found |= set(self._steps) - {step_id}
            if step_id in found:
                raise ConfigError(f"step {step_id!r} refers to itself")
            unknown = sorted(found - set(self._steps))
            if unknown:
                raise ConfigError(f"step {step_id!r} refers to unknown steps: {unknown}")
            deps[step_id] = found
        return deps

    def _find_cycle(self, remaining: dict[str, set[str]]) -> list[str]:
        """Walk dependencies among the stuck steps until one repeats; return that loop."""
        current = next(iter(remaining))
        path: list[str] = []
        while current not in path:
            path.append(current)
            current = next(dep for dep in sorted(remaining[current]) if dep in remaining)
        return [*path[path.index(current) :], current]
