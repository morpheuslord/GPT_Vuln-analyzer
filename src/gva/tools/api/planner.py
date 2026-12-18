"""Turns a spec, a dependency graph and the operator's identities into replay requests.

The planner only builds requests; the executor decides whether each may be sent. Every
``plan_*`` method returns ``(requests, skip_reasons)`` so a missing prerequisite shows up
in the report instead of silently producing nothing.
"""

from __future__ import annotations

import re
from itertools import combinations
from typing import Any, ClassVar

from gva.tools.api.graph import DependencyGraph
from gva.tools.api.models import ApiInputs, ApiSpec, Identity, Operation, ReplayRecord, ReplayRequest
from gva.tools.api.oracles import Role

SAFE_ID = re.compile(r"^[A-Za-z0-9._~%:-]{1,64}$")
Plan = tuple[list[ReplayRequest], list[str]]


class ProbePlanner:
    """Builds the probe sets for each oracle family."""

    def __init__(self, spec: ApiSpec, graph: DependencyGraph, inputs: ApiInputs) -> None:
        self.spec = spec
        self.graph = graph
        self.inputs = inputs

    @property
    def users(self) -> list[Identity]:
        return [i for i in self.inputs.identities if i.kind == "user"]

    @property
    def anon(self) -> Identity | None:
        return next((i for i in self.inputs.identities if i.kind == "anonymous"), None)

    @staticmethod
    def missing_id(object_id: str) -> str:
        """An ID with the same shape as a real one that should not exist: all nines, or all-zero hex.

        An ID with no digits or hex letters would map onto itself, so it gets a marker suffix instead.
        """
        if object_id.isdigit():
            return "9" * max(len(object_id), 3)
        missing = re.sub(r"[0-9a-fA-F]", "0", object_id)
        return missing if missing != object_id else f"{object_id[:56]}-gva404"

    @staticmethod
    def fill(op: Operation, object_id: str) -> str | None:
        """Put an ID into the operation's path; None when the ID is unsafe or other placeholders remain."""
        if op.object_param is None or not SAFE_ID.match(object_id):
            return None
        path = op.path.replace("{" + op.object_param + "}", object_id)
        return None if "{" in path else path

    def _flat_object_ops(self, skips: list[str]) -> list[Operation]:
        ops = [o for o in self.graph.object_ops() if len(self.graph.chain(o)) == 1 and len(o.path_params) == 1]
        if not ops:
            skips.append("no object operations (path ending in an ID) in the spec")
        return ops

    def _owner_ids(self, owner: Identity, resource: str) -> list[str]:
        return owner.owns.get(resource, [])[: self.inputs.max_id_walk]

    def _make(
        self, op: Operation, path: str, identity: Identity, oracle: str, role: Role, ref: str, method: str | None = None
    ) -> ReplayRequest:
        return ReplayRequest(
            op_id=op.op_id,
            method=method or op.method,
            path=path,
            identity=identity.label,
            oracle=oracle,
            object_ref=ref,
            purpose=role.value,
        )

    def plan_read_probes(self) -> Plan:
        """Owner baseline, other-identity, anonymous, missing-ID, HEAD and OPTIONS probes for every GET object op."""
        reqs: list[ReplayRequest] = []
        skips: list[str] = []
        users = self.users
        if len(users) < 2:
            skips.append("owner-vs-other checks need at least two user identities")
        for op in self._flat_object_ops(skips):
            if op.method != "GET":
                continue
            resource = self.graph.resource_of(op) or ""
            owners = [u for u in users if u.owns.get(resource)]
            if not owners:
                skips.append(f"no owner IDs given for resource {resource!r}")
                continue
            for owner in owners:
                for index, oid in enumerate(self._owner_ids(owner, resource)):
                    path = self.fill(op, oid)
                    if path is None:
                        skips.append(f"owned ID for {resource!r} has unsafe characters")
                        continue
                    reqs.append(self._make(op, path, owner, "bola", Role.OWNER, oid))
                    if self.anon:
                        reqs.append(self._make(op, path, self.anon, "anon", Role.ANON, oid))
                    for other in (u for u in users if u.label != owner.label):
                        reqs.append(self._make(op, path, other, "bola", Role.OTHER, oid))
                        if index == 0:
                            miss = self.missing_id(oid)
                            reqs.append(self._make(op, self.fill(op, miss) or path, other, "leak", Role.MISSING, miss))
                            reqs.append(self._make(op, path, other, "verb", Role.HEAD, oid, "HEAD"))
                    if index == 0:
                        if self.anon:
                            reqs.append(self._make(op, path, self.anon, "verb", Role.HEAD, oid, "HEAD"))
                        reqs.append(self._make(op, path, owner, "verb", Role.OPTIONS, oid, "OPTIONS"))
        return reqs, skips

    def plan_version_diff(self) -> Plan:
        """The same object request under each pair of configured version prefixes, same identity."""
        prefixes = self.inputs.version_prefixes
        if len(prefixes) < 2:
            return [], ["version diff needs at least two version_prefixes"]
        reqs: list[ReplayRequest] = []
        skips: list[str] = []
        seen: set[str] = set()
        for op in self._flat_object_ops(skips):
            if op.method != "GET":
                continue
            resource = self.graph.resource_of(op) or ""
            owner = next((u for u in self.users if u.owns.get(resource)), None)
            if owner is None:
                skips.append(f"no owner IDs for resource {resource!r} (version diff)")
                continue
            oid = owner.owns[resource][0]
            tail = self.fill(op, oid)
            if tail is None:
                continue
            tail = re.sub(r"^/(v\d+(\.\d+)*|api)(?=/)", "", tail, flags=re.IGNORECASE)
            if tail in seen:
                continue
            seen.add(tail)
            for old, new in combinations(prefixes, 2):
                reqs.append(self._make(op, f"{new}{tail}", owner, "version", Role.VERSION_NEW, oid))
                reqs.append(self._make(op, f"{old}{tail}", owner, "version", Role.VERSION_OLD, oid))
            if self.anon:
                for old, new in combinations(prefixes, 2):
                    reqs.append(self._make(op, f"{new}{tail}", self.anon, "version", Role.VERSION_NEW, oid))
                    reqs.append(self._make(op, f"{old}{tail}", self.anon, "version", Role.VERSION_OLD, oid))
        return reqs, skips

    MARKERS: ClassVar[dict[str, Any]] = {"string": "gva-probe", "boolean": True, "integer": 0, "number": 0}

    def plan_mass_assignment(self) -> Plan:
        """Baseline GET, one readOnly-field write, re-read GET per field. State-changing: needs every gate."""
        from gva.tools.api.lint import SpecLinter

        if not self.inputs.allow_state_changing:
            return [], ["mass assignment probes skipped: state_changing_disabled"]
        owners = [u for u in self.users if u.owned]
        if not owners:
            return [], ["mass assignment probes skipped: no operator-owned identity"]
        reqs: list[ReplayRequest] = []
        skips: list[str] = []
        for op in self._flat_object_ops(skips):
            if op.method not in ("PATCH", "PUT") or not op.request_schema:
                continue
            reader = next((o for o in self.spec.operations if o.method == "GET" and o.path == op.path), None)
            resource = self.graph.resource_of(op) or ""
            owner = next((u for u in owners if u.owns.get(resource)), None)
            if reader is None or owner is None:
                skips.append(f"mass assignment on {op.op_id}: no GET twin or no owned object")
                continue
            path = self.fill(op, owner.owns[resource][0])
            if path is None:
                continue
            ref = owner.owns[resource][0]
            fields = [
                (n, s)
                for n, s in SpecLinter.walk_properties(op.request_schema)
                if s.get("readOnly") is True and "." not in n and s.get("type") in self.MARKERS
            ][:3]
            for name, schema in fields:
                reqs.append(self._make(reader, path, owner, "mass", Role.BASELINE, ref))
                probe = self._make(op, path, owner, "mass", Role.MARKER, ref)
                reqs.append(probe.model_copy(update={"json_body": {name: self.MARKERS[schema["type"]]}}))
                reqs.append(self._make(reader, path, owner, "mass", Role.REREAD, ref))
        return reqs, skips

    def plan_hierarchy(self) -> Plan:
        """Safe GETs: an owned child object requested under its real parent, then under someone else's."""
        reqs: list[ReplayRequest] = []
        skips: list[str] = []
        for op in self.spec.operations:
            chain = self.graph.chain(op)
            if op.method != "GET" or len(chain) != 2 or len(op.path_params) != 2 or op.credential_like:
                continue
            parent_param, child_param = op.path_params[0].name, op.path_params[1].name
            parent_res, child_res = chain
            owners = [u for u in self.users if u.owns.get(child_res) and u.owns.get(parent_res)]
            if not owners:
                skips.append(f"hierarchy check on {op.op_id}: need owned {parent_res} and {child_res} IDs")
                continue
            for owner in owners:
                own_parent = owner.owns[parent_res][0]
                foreign = next(
                    (p for u in self.users if u.label != owner.label for p in u.owns.get(parent_res, [])), None
                )
                if foreign is None:
                    skips.append(f"hierarchy check on {op.op_id}: no foreign {parent_res} ID available")
                    continue
                for child in self._owner_ids(owner, child_res):
                    for parent, role in ((own_parent, Role.PARENT_OK), (foreign, Role.PARENT_WRONG)):
                        if not (SAFE_ID.match(parent) and SAFE_ID.match(child)):
                            continue
                        path = op.path.replace("{" + parent_param + "}", parent).replace("{" + child_param + "}", child)
                        reqs.append(self._make(op, path, owner, "life", role, child))
        return reqs, skips

    def plan_lifecycle(self) -> Plan:
        """State-changing: create an owned object. ``follow_up`` then plans read, delete, read-again on it."""
        if not self.inputs.allow_state_changing:
            return [], ["lifecycle probes skipped: state_changing_disabled"]
        owner = next((u for u in self.users if u.owned), None)
        if owner is None:
            return [], ["lifecycle probes skipped: no operator-owned identity"]
        reqs: list[ReplayRequest] = []
        skips: list[str] = []
        for op in self.graph.creation_order():
            resource = self.graph.resource_of(op)
            if op.credential_like or resource is None or len(self.graph.chain(op)) != 1 or not op.request_schema:
                continue
            if self._twin(resource, "GET") is None or self._twin(resource, "DELETE") is None:
                skips.append(f"lifecycle on {op.op_id}: no GET and DELETE for {resource!r}")
                continue
            body = self._sample_body(op.request_schema)
            reqs.append(
                ReplayRequest(
                    op_id=op.op_id,
                    method="POST",
                    path=op.path,
                    identity=owner.label,
                    json_body=body,
                    oracle="life",
                    purpose=Role.CREATE.value,
                )
            )
        return reqs, skips

    def follow_up(self, created: ReplayRecord) -> list[ReplayRequest]:
        """Read, delete and re-read the object a create call just made. Only that object, never an owned one."""
        # Only a create call's own record names an object we made; a read or re-read of it must not chain again.
        if created.request.purpose != Role.CREATE.value:
            return []
        body = created.body_json
        oid = str(body.get("id")) if isinstance(body, dict) and body.get("id") is not None else ""
        if not created.ok or not SAFE_ID.match(oid):
            return []
        resource = next(
            (self.graph.resource_of(o) for o in self.spec.operations if o.op_id == created.request.op_id), None
        )
        reader, deleter = self._twin(resource or "", "GET"), self._twin(resource or "", "DELETE")
        path = self.fill(reader, oid) if reader else None
        if reader is None or deleter is None or path is None:
            return []
        identity = self._identity(created.request.identity)
        return [
            self._make(reader, path, identity, "life", Role.BASELINE, oid),
            self._make(deleter, path, identity, "life", Role.DELETE, oid),
            self._make(reader, path, identity, "life", Role.REREAD, oid),
        ]

    def _identity(self, label: str) -> Identity:
        return next(i for i in self.inputs.identities if i.label == label)

    def _twin(self, resource: str, method: str) -> Operation | None:
        return next(
            (o for o in self.graph.consumers(resource) if o.method == method and len(self.graph.chain(o)) == 1), None
        )

    @staticmethod
    def _sample_body(schema: dict[str, Any]) -> dict[str, Any]:
        samples = {"string": "gva-probe", "integer": 1, "number": 1, "boolean": False}
        found = schema.get("properties")
        props: dict[str, Any] = found if isinstance(found, dict) else {}
        return {
            n: samples[s["type"]]
            for n, s in props.items()
            if isinstance(s, dict) and s.get("type") in samples and not s.get("readOnly")
        }

    INTROSPECTION = "query { __schema { queryType { name } } }"

    def plan_graphql(self) -> Plan:
        """Read-only GraphQL probes: introspection, then owner/other ``node(id:)`` and neighbouring IDs.

        An identity's own Global IDs are listed under ``owns["graphql"]``.
        """
        from gva.tools.api.oracles import GlobalIdCodec

        path = self.inputs.graphql_path
        if path is None:
            return [], ["no graphql_path given"]
        reqs: list[ReplayRequest] = []
        skips: list[str] = []

        def make(identity: Identity, role: Role, query: str, ref: str | None, op: str) -> ReplayRequest:
            return ReplayRequest(
                op_id=op,
                method="POST",
                path=path,
                identity=identity.label,
                graphql_query=query,
                oracle="gql",
                object_ref=ref,
                purpose=role.value,
            )

        prober = self.anon or (self.users[0] if self.users else None)
        if prober is not None:
            reqs.append(make(prober, Role.GQL_INTROSPECT, self.INTROSPECTION, None, "graphql.introspect"))
        owners = [u for u in self.users if u.owns.get("graphql")]
        if len(self.users) < 2 or not owners:
            skips.append("graphql Global-ID checks need two user identities and owned Global IDs under owns['graphql']")
            return reqs, skips
        for owner in owners:
            for gid in owner.owns["graphql"][: self.inputs.max_id_walk]:
                if GlobalIdCodec.decode(gid) is None:
                    skips.append("an owned Global ID did not decode; skipped")
                    continue
                reqs.append(make(owner, Role.GQL_OWNER, self._node_query(gid), gid, "graphql.node"))
                for other in (u for u in self.users if u.label != owner.label):
                    reqs.append(make(other, Role.GQL_OTHER, self._node_query(gid), gid, "graphql.node"))
                    known = set(other.owns.get("graphql", []))
                    for near in GlobalIdCodec.neighbours(gid, max(self.inputs.max_id_walk - 2, 0)):
                        if near not in known and near not in owner.owns["graphql"]:
                            reqs.append(make(other, Role.GQL_OTHER, self._node_query(near), near, "graphql.node"))
        return reqs, skips

    @staticmethod
    def _node_query(gid: str) -> str:
        """Fixed template. The ID is restricted to base64 characters so it cannot break out of the string."""
        return 'query { node(id: "' + gid + '") { id __typename } }'
