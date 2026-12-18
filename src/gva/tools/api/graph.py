"""Who creates what, and which resources live under which: the RESTler-style dependency view."""

from __future__ import annotations

import re

from gva.tools.api.models import ApiSpec, Operation

VERSION_SEGMENT = re.compile(r"^(v\d+(\.\d+)*|api)$", re.IGNORECASE)


class DependencyGraph:
    """Links producers (POST on a collection) to consumers (operations on one object)."""

    def __init__(self, spec: ApiSpec) -> None:
        self.spec = spec

    @staticmethod
    def chain(op: Operation) -> list[str]:
        """Resource names along the path, outermost first. ``/v2/users/{u}/orders/{id}`` gives users, orders."""
        segments = [s for s in op.path.split("/") if s and not VERSION_SEGMENT.match(s)]
        return [s for s in segments if not s.startswith("{")]

    def resource_of(self, op: Operation) -> str | None:
        chain = self.chain(op)
        return chain[-1] if chain else None

    def parent_of(self, resource: str) -> str | None:
        for op in self.spec.operations:
            chain = self.chain(op)
            if resource in chain and chain.index(resource) > 0:
                return chain[chain.index(resource) - 1]
        return None

    def producers(self, resource: str) -> list[Operation]:
        return [
            o
            for o in self.spec.operations
            if o.method == "POST" and o.object_param is None and self.resource_of(o) == resource
        ]

    def consumers(self, resource: str) -> list[Operation]:
        return [o for o in self.spec.operations if o.object_param and self.resource_of(o) == resource]

    def object_ops(self) -> list[Operation]:
        """Operations that address one object by ID."""
        return [o for o in self.spec.operations if o.object_param and not o.credential_like]

    def creation_order(self) -> list[Operation]:
        """Producers with parents before children, ties broken by path so the order is stable."""
        posts = [o for o in self.spec.operations if o.method == "POST" and o.object_param is None]
        return sorted(posts, key=lambda o: (len(self.chain(o)), o.path, o.op_id))
