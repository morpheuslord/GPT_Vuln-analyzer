"""Differential oracles: pure functions of recorded replays.

Each oracle compares the same logical request under different conditions (owner vs other,
anonymous vs authenticated, HEAD vs GET, v1 vs v2 ...) and reports a hit only when the
recorded responses prove it. Hits that make an authorisation claim carry the response pair.
Nothing here sends traffic.
"""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from collections import defaultdict
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, ClassVar

from pydantic import BaseModel, Field

from gva.core.evidence import Severity
from gva.tools.api.lint import SENSITIVE_NAME
from gva.tools.api.models import ApiInputs, ApiSpec, ReplayRecord, ReplayRequest

ERROR_KEYS = {"error", "errors", "message", "detail", "status", "code", "title"}
DENIED = {401, 403, 404}


class Role(StrEnum):
    """What a replay is for, so oracles can tell a baseline from a probe."""

    OWNER = "owner"
    OTHER = "other"
    ANON = "anon"
    MISSING = "missing"
    HEAD = "head"
    OPTIONS = "options"
    MARKER = "marker"
    BASELINE = "baseline"
    CREATE = "create"
    DELETE = "delete"
    REREAD = "reread"
    PARENT_OK = "parent_ok"
    PARENT_WRONG = "parent_wrong"
    VERSION_NEW = "version_new"
    VERSION_OLD = "version_old"
    GQL_OWNER = "gql_owner"
    GQL_OTHER = "gql_other"
    GQL_INTROSPECT = "gql_introspect"


class FieldDiff(BaseModel):
    """Field-level comparison of two JSON bodies, computed in code. Paths are dotted and sorted."""

    shared_equal: list[str] = Field(default_factory=list)
    shared_different: list[str] = Field(default_factory=list)
    only_owner: list[str] = Field(default_factory=list)
    only_other: list[str] = Field(default_factory=list)

    @staticmethod
    def flatten(node: Any, prefix: str = "") -> dict[str, str]:
        """Leaf path to JSON text. Arrays use ``[]`` and merge their elements' values."""
        out: dict[str, list[str]] = defaultdict(list)

        def walk(n: Any, p: str, depth: int) -> None:
            if depth > 8:
                return
            if isinstance(n, dict):
                for k, v in n.items():
                    walk(v, f"{p}.{k}" if p else str(k), depth + 1)
            elif isinstance(n, list):
                for item in n[:50]:
                    walk(item, f"{p}[]", depth + 1)
            else:
                out[p].append(json.dumps(n, sort_keys=True))

        walk(node, prefix, 0)
        return {k: "|".join(v) for k, v in out.items()}

    @classmethod
    def compare(cls, owner: Any, other: Any) -> FieldDiff:
        a, b = cls.flatten(owner), cls.flatten(other)
        shared = set(a) & set(b)
        return cls(
            shared_equal=sorted(k for k in shared if a[k] == b[k]),
            shared_different=sorted(k for k in shared if a[k] != b[k]),
            only_owner=sorted(set(a) - set(b)),
            only_other=sorted(set(b) - set(a)),
        )

    def meaningful(self, flat: dict[str, str]) -> list[str]:
        """Equal fields that say something: not IDs, not constants like null, true or 0."""
        return [
            p
            for p in self.shared_equal
            if p.split(".")[-1] != "id"
            and not p.split(".")[-1].endswith("_id")
            and flat.get(p) not in ("null", "true", "false", "0", '""')
        ]


class ReplayPair(BaseModel):
    """The two responses behind an authorisation claim."""

    owner: ReplayRecord
    other: ReplayRecord


class OracleHit(BaseModel):
    rule_id: str
    op_id: str
    subject: str
    title: str
    severity: Severity
    owasp: str
    cwe: str
    rule_confidence: float
    pair: ReplayPair | None = None
    records: list[ReplayRecord] = Field(default_factory=list)
    field_diff: FieldDiff | None = None
    ambiguous: bool = False
    detail: dict[str, Any] = Field(default_factory=dict)

    def evidence_records(self) -> list[ReplayRecord]:
        """Every record this hit rests on, pair first."""
        base = [self.pair.owner, self.pair.other] if self.pair else []
        return [*base, *self.records]


@dataclass
class OracleContext:
    spec: ApiSpec | None
    inputs: ApiInputs

    def subject(self, req: ReplayRequest) -> str:
        if self.spec is not None:
            try:
                op = self.spec.operation(req.op_id)
                return f"{op.method} {op.path}"
            except KeyError:
                pass
        return f"{req.method} {req.path}"

    def secured(self, op_id: str) -> bool:
        if self.spec is None:
            return True
        try:
            return self.spec.operation(op_id).secured
        except KeyError:
            return True


class Oracle(ABC):
    """One rule family. ``evaluate`` reads records and returns hits; it never sends anything."""

    rule_id: ClassVar[str]
    oracle_tag: ClassVar[str]

    @abstractmethod
    def evaluate(self, records: list[ReplayRecord], ctx: OracleContext) -> list[OracleHit]: ...

    @staticmethod
    def with_role(records: list[ReplayRecord], role: Role) -> list[ReplayRecord]:
        return [r for r in records if r.request.purpose == role.value]

    @staticmethod
    def error_shaped(rec: ReplayRecord) -> bool:
        body = rec.body_json
        if body in (None, {}, [], "") and not rec.body_text.strip():
            return True
        if isinstance(body, dict):
            return not body or set(body) <= ERROR_KEYS
        return body in ([], "")

    @classmethod
    def usable(cls, rec: ReplayRecord) -> bool:
        """A 2xx response with real content, so an empty or error-shaped 200 never confirms anything."""
        return rec.ok and not cls.error_shaped(rec)

    def hit(
        self,
        ctx: OracleContext,
        rec: ReplayRecord,
        title: str,
        severity: Severity,
        owasp: str,
        cwe: str,
        confidence: float,
        **kw: Any,
    ) -> OracleHit:
        return OracleHit(
            rule_id=kw.pop("rule_id", self.rule_id),
            op_id=rec.request.op_id,
            subject=ctx.subject(rec.request),
            title=title,
            severity=severity,
            owasp=owasp,
            cwe=cwe,
            rule_confidence=confidence,
            **kw,
        )


class OwnerVsOtherOracle(Oracle):
    """BOLA: another identity reads the owner's object. Field-level diff included."""

    rule_id = "GVA-API-BOLA-001"
    oracle_tag = "bola"

    def evaluate(self, records: list[ReplayRecord], ctx: OracleContext) -> list[OracleHit]:
        hits: list[OracleHit] = []
        anon_by_key = {(r.request.op_id, r.request.object_ref): r for r in self.with_role(records, Role.ANON)}
        for owner in self.with_role(records, Role.OWNER):
            if not self.usable(owner):
                continue
            key = (owner.request.op_id, owner.request.object_ref)
            for other in self.with_role(records, Role.OTHER):
                if (other.request.op_id, other.request.object_ref) != key or not self.usable(other):
                    continue
                hits.extend(self._judge(owner, other, anon_by_key.get(key), ctx))
        return hits

    def _judge(
        self, owner: ReplayRecord, other: ReplayRecord, anon: ReplayRecord | None, ctx: OracleContext
    ) -> list[OracleHit]:
        pair = ReplayPair(owner=owner, other=other)
        if owner.body_json is None or other.body_json is None:
            same = owner.body_sha256 == other.body_sha256 and bool(owner.body_text)
            diff, meaningful = FieldDiff(), ["<body>"] if same else []
        else:
            diff = FieldDiff.compare(owner.body_json, other.body_json)
            meaningful = diff.meaningful(FieldDiff.flatten(owner.body_json))
        if not meaningful:
            return []
        detail = {
            "identity": other.request.identity,
            "object": other.request.object_ref,
            "equal_fields": meaningful[:20],
        }
        if anon is not None and self.usable(anon) and anon.body_sha256 == other.body_sha256:
            return [
                self.hit(
                    ctx,
                    other,
                    "Object appears to be public data",
                    Severity.INFO,
                    "API1:2023",
                    "CWE-639",
                    0.5,
                    pair=pair,
                    field_diff=diff,
                    ambiguous=True,
                    detail=detail,
                )
            ]
        return [
            self.hit(
                ctx,
                other,
                "Another identity can read the owner's object (BOLA)",
                Severity.HIGH,
                "API1:2023",
                "CWE-639",
                0.9,
                pair=pair,
                field_diff=diff,
                detail=detail,
            )
        ]


class AnonVsAuthOracle(Oracle):
    """An unauthenticated caller gets the same content a secured operation gives its owner."""

    rule_id = "GVA-API-AUTH-001"
    oracle_tag = "anon"

    def evaluate(self, records: list[ReplayRecord], ctx: OracleContext) -> list[OracleHit]:
        hits = []
        owners = {(r.request.op_id, r.request.object_ref): r for r in self.with_role(records, Role.OWNER)}
        for anon in self.with_role(records, Role.ANON):
            owner = owners.get((anon.request.op_id, anon.request.object_ref))
            if owner is None or not self.usable(anon) or not self.usable(owner) or not ctx.secured(anon.request.op_id):
                continue
            same = anon.body_sha256 == owner.body_sha256
            hits.append(
                self.hit(
                    ctx,
                    anon,
                    "Secured operation answers without authentication",
                    Severity.HIGH if same else Severity.MEDIUM,
                    "API2:2023",
                    "CWE-306",
                    0.9 if same else 0.6,
                    pair=ReplayPair(owner=owner, other=anon),
                    field_diff=FieldDiff.compare(owner.body_json, anon.body_json),
                    ambiguous=not same,
                    detail={"object": anon.request.object_ref, "same_body": same},
                )
            )
        return hits


class ExistenceLeakOracle(Oracle):
    """Denied requests answer differently for objects that exist and objects that do not."""

    rule_id = "GVA-API-LEAK-001"
    oracle_tag = "leak"

    def evaluate(self, records: list[ReplayRecord], ctx: OracleContext) -> list[OracleHit]:
        hits = []
        existing = self.with_role(records, Role.OTHER)
        missing = self.with_role(records, Role.MISSING)
        for op_id, identity in sorted({(r.request.op_id, r.request.identity) for r in missing}):
            e = [r for r in existing if (r.request.op_id, r.request.identity) == (op_id, identity) and not r.ok]
            m = [r for r in missing if (r.request.op_id, r.request.identity) == (op_id, identity) and not r.ok]
            if not e or not m:
                continue
            if self._signature(e[0]) != self._signature(m[0]):
                hits.append(
                    self.hit(
                        ctx,
                        e[0],
                        "Response differs between existing and non-existing objects",
                        Severity.LOW,
                        "API1:2023",
                        "CWE-203",
                        0.8,
                        records=[e[0], m[0]],
                        detail={"existing_status": e[0].status, "missing_status": m[0].status, "identity": identity},
                    )
                )
        return hits

    @staticmethod
    def _signature(rec: ReplayRecord) -> tuple[Any, ...]:
        keys = tuple(sorted(rec.body_json)) if isinstance(rec.body_json, dict) else ()
        return rec.status, keys, re.sub(r"\d+", "N", rec.body_text)


class VerbConsistencyOracle(Oracle):
    """HEAD slipping past a check GET enforces, and verbs the server advertises that the spec never documented."""

    rule_id = "GVA-API-AUTH-002"
    oracle_tag = "verb"
    DEFAULT_VERBS: ClassVar[set[str]] = {"GET", "HEAD", "OPTIONS"}

    def evaluate(self, records: list[ReplayRecord], ctx: OracleContext) -> list[OracleHit]:
        hits = []
        gets = {
            (r.request.op_id, r.request.identity, r.request.object_ref): r
            for r in [*self.with_role(records, Role.OTHER), *self.with_role(records, Role.ANON)]
        }
        for head in self.with_role(records, Role.HEAD):
            get = gets.get((head.request.op_id, head.request.identity, head.request.object_ref))
            if get is not None and head.ok and get.status in DENIED:
                hits.append(
                    self.hit(
                        ctx,
                        head,
                        "HEAD succeeds where GET is denied",
                        Severity.MEDIUM,
                        "API5:2023",
                        "CWE-285",
                        0.85,
                        records=[get, head],
                        detail={"get_status": get.status, "head_status": head.status},
                    )
                )
        if ctx.spec is not None:
            hits.extend(self._hidden_verbs(records, ctx))
        return hits

    def _hidden_verbs(self, records: list[ReplayRecord], ctx: OracleContext) -> list[OracleHit]:
        assert ctx.spec is not None  # noqa: S101
        hits = []
        for rec in self.with_role(records, Role.OPTIONS):
            allow = {v.strip().upper() for v in rec.headers.get("allow", "").split(",") if v.strip()}
            try:
                path = ctx.spec.operation(rec.request.op_id).path
            except KeyError:
                continue
            documented = {o.method for o in ctx.spec.operations if o.path == path}
            extra = sorted(allow - documented - self.DEFAULT_VERBS)
            if extra:
                hits.append(
                    self.hit(
                        ctx,
                        rec,
                        "Server advertises verbs the spec does not document",
                        Severity.LOW,
                        "API9:2023",
                        "CWE-16",
                        0.7,
                        records=[rec],
                        detail={"verbs": extra},
                    )
                )
        return hits


class DataExposureOracle(Oracle):
    """Responses that carry more than the spec declares, or fields whose names say they are secret."""

    rule_id = "GVA-API-DATA-001"
    oracle_tag = "data"

    def evaluate(self, records: list[ReplayRecord], ctx: OracleContext) -> list[OracleHit]:
        from gva.tools.api.lint import SpecLinter

        hits, seen = [], set()
        for rec in records:
            if not self.usable(rec) or rec.body_json is None:
                continue
            observed = {re.sub(r"\[\]", "", p) for p in FieldDiff.flatten(rec.body_json)}
            observed = {p for p in observed if p}
            declared = self._declared(ctx, rec, SpecLinter)
            undeclared = sorted(observed - declared) if declared else []
            sensitive = sorted(p for p in observed if SENSITIVE_NAME.search(p.split(".")[-1]))
            fields = sorted(set(undeclared) | set(sensitive))
            key = (rec.request.op_id, tuple(fields))
            if not fields or key in seen:
                continue
            seen.add(key)
            hits.append(
                self.hit(
                    ctx,
                    rec,
                    "Response exposes more data than the API declares or should return",
                    Severity.MEDIUM if sensitive else Severity.LOW,
                    "API3:2023",
                    "CWE-213",
                    0.8,
                    records=[rec],
                    detail={"undeclared": undeclared, "sensitive": sensitive},
                )
            )
        return hits

    @staticmethod
    def _declared(ctx: OracleContext, rec: ReplayRecord, linter: Any) -> set[str]:
        if ctx.spec is None:
            return set()
        try:
            op = ctx.spec.operation(rec.request.op_id)
        except KeyError:
            return set()
        schema = op.response_schemas.get(str(rec.status)) or {}
        return {name for name, _ in linter.walk_properties(schema)}


class LeakageOracle(Oracle):
    """Stack traces, SQL errors and version banners in any recorded response."""

    rule_id = "GVA-API-LEAK-002"
    oracle_tag = "leak"
    BODY_SIGNATURES: ClassVar[dict[str, re.Pattern[str]]] = {
        "python-traceback": re.compile(r"Traceback \(most recent call last\)"),
        "java-stack": re.compile(r"\bat (?:com|java|org|javax)\.[\w.$]+\("),
        "dotnet-exception": re.compile(r"System\.\w+Exception"),
        "sql-error": re.compile(r"SQLSTATE|ORA-\d{5}|syntax error at or near|SQLite3?::"),
        "server-path": re.compile(r"/usr/lib/python|site-packages|/var/www/|C:\\\\inetpub"),
        "thread-exception": re.compile(r"Exception in thread"),
        "php-fatal": re.compile(r"Fatal error:.{0,80} on line \d+"),
    }
    BANNER_HEADERS = ("x-powered-by", "server")

    def evaluate(self, records: list[ReplayRecord], ctx: OracleContext) -> list[OracleHit]:
        hits, seen = [], set()
        for rec in records:
            found = sorted(name for name, pat in self.BODY_SIGNATURES.items() if pat.search(rec.body_text))
            found += sorted(f"banner:{h}" for h in self.BANNER_HEADERS if re.search(r"\d", rec.headers.get(h, "")))
            key = (rec.request.op_id, tuple(found))
            if not found or key in seen:
                continue
            seen.add(key)
            traced = any(not f.startswith("banner:") for f in found)
            hits.append(
                self.hit(
                    ctx,
                    rec,
                    "Response leaks debug or version information",
                    Severity.MEDIUM if traced else Severity.LOW,
                    "API8:2023",
                    "CWE-209",
                    0.9,
                    records=[rec],
                    detail={"signatures": found, "status": rec.status},
                )
            )
        return hits


class MassAssignmentOracle(Oracle):
    """A readOnly field written through a PATCH/PUT/POST stuck when the object was read back."""

    rule_id = "GVA-API-MASS-001"
    oracle_tag = "mass"

    def evaluate(self, records: list[ReplayRecord], ctx: OracleContext) -> list[OracleHit]:
        hits = []
        baselines: dict[tuple[str, str | None], ReplayRecord] = {}
        pending: dict[tuple[str, str | None], ReplayRecord] = {}
        for rec in records:
            if rec.request.oracle != self.oracle_tag:
                continue  # lifecycle and traffic records use the same roles; only mass probes count here
            key = (rec.request.identity, rec.request.object_ref)
            role = rec.request.purpose
            if role == Role.BASELINE.value:
                baselines[key] = rec
            elif role == Role.MARKER.value and rec.ok:
                pending[key] = rec
            elif role == Role.REREAD.value and key in pending and key in baselines:
                marker, base = pending.pop(key), baselines[key]
                field, value = next(iter((marker.request.json_body or {"": None}).items()))
                after = rec.body_json.get(field) if isinstance(rec.body_json, dict) else None
                before = base.body_json.get(field) if isinstance(base.body_json, dict) else None
                echoed = marker.body_json.get(field) if isinstance(marker.body_json, dict) else None
                # Writing an ownership field can move the object out of reach, so the re-read answers 403/404.
                # The write still stuck when the PATCH answer itself carried the new value.
                lost = rec.status in (403, 404) and echoed == value
                if field and before != value and (after == value or lost):
                    hits.append(
                        self.hit(
                            ctx,
                            marker,
                            "Read-only field can be written (mass assignment)",
                            Severity.HIGH,
                            "API3:2023",
                            "CWE-915",
                            0.85,
                            records=[base, marker, rec],
                            detail={"field": field, "object": rec.request.object_ref},
                        )
                    )
                baselines[key] = rec  # the next field probe starts from what the object looks like now
        return hits


class LifecycleOracle(Oracle):
    """RESTler-style lifecycle rules: use-after-free and resource hierarchy."""

    oracle_tag = "life"
    rule_id = "GVA-API-LIFE-001"

    def evaluate(self, records: list[ReplayRecord], ctx: OracleContext) -> list[OracleHit]:
        return [*self._use_after_free(records, ctx), *self._hierarchy(records, ctx)]

    def _use_after_free(self, records: list[ReplayRecord], ctx: OracleContext) -> list[OracleHit]:
        hits = []
        state: dict[tuple[str, str | None], dict[str, ReplayRecord]] = defaultdict(dict)
        for rec in records:
            if rec.request.oracle != self.oracle_tag:
                continue
            key = (rec.request.identity, rec.request.object_ref)
            role = rec.request.purpose
            if role == Role.BASELINE.value:
                state[key]["base"] = rec
            elif role == Role.DELETE.value and rec.ok:
                state[key]["delete"] = rec
            elif role == Role.REREAD.value and {"base", "delete"} <= set(state[key]) and self.usable(rec):
                base = state[key]["base"]
                hits.append(
                    self.hit(
                        ctx,
                        rec,
                        "Deleted object is still readable (use after free)",
                        Severity.MEDIUM,
                        "API1:2023",
                        "CWE-672",
                        0.85,
                        records=[base, state[key]["delete"], rec],
                        detail={"object": rec.request.object_ref, "same_body": base.body_sha256 == rec.body_sha256},
                    )
                )
        return hits

    def _hierarchy(self, records: list[ReplayRecord], ctx: OracleContext) -> list[OracleHit]:
        hits = []
        ok = {(r.request.identity, r.request.object_ref): r for r in self.with_role(records, Role.PARENT_OK)}
        for wrong in self.with_role(records, Role.PARENT_WRONG):
            base = ok.get((wrong.request.identity, wrong.request.object_ref))
            if base is not None and self.usable(base) and self.usable(wrong):
                hits.append(
                    self.hit(
                        ctx,
                        wrong,
                        "Child object resolves under the wrong parent",
                        Severity.MEDIUM,
                        "API1:2023",
                        "CWE-639",
                        0.8,
                        rule_id="GVA-API-LIFE-002",
                        records=[base, wrong],
                        detail={"object": wrong.request.object_ref, "path": wrong.request.path},
                    )
                )
        return hits


class VersionDiffOracle(Oracle):
    """The same request against two API versions: an old version that is open where the new one is closed."""

    rule_id = "GVA-API-VER-001"
    oracle_tag = "version"

    def evaluate(self, records: list[ReplayRecord], ctx: OracleContext) -> list[OracleHit]:
        prefixes = sorted(ctx.inputs.version_prefixes, key=len, reverse=True)
        order = {p: i for i, p in enumerate(ctx.inputs.version_prefixes)}
        split = [(r, *self._split(r.request.path, prefixes)) for r in records if r.request.oracle == self.oracle_tag]
        hits, seen = [], set()
        for new, new_prefix, tail in split:
            for old, old_prefix, old_tail in split:
                if (
                    tail != old_tail
                    or new.request.identity != old.request.identity
                    or new.request.object_ref != old.request.object_ref
                    or order.get(old_prefix or "", -1) >= order.get(new_prefix or "", -1)
                    or not new_prefix
                ):
                    continue
                key = (new.request.identity, tail, old_prefix, new_prefix)
                if key in seen:
                    continue
                seen.add(key)
                hits.extend(self._compare(new, old, ctx, old_prefix or "", new_prefix))
        return hits

    @staticmethod
    def _split(path: str, prefixes: list[str]) -> tuple[str | None, str]:
        for prefix in prefixes:
            if path == prefix or path.startswith(prefix + "/"):
                return prefix, path[len(prefix) :]
        return None, path

    def _compare(
        self, new: ReplayRecord, old: ReplayRecord, ctx: OracleContext, old_prefix: str, new_prefix: str
    ) -> list[OracleHit]:
        detail = {
            "identity": new.request.identity,
            "old": old_prefix,
            "new": new_prefix,
            "old_status": old.status,
            "new_status": new.status,
        }
        pair = ReplayPair(owner=new, other=old)
        if self.usable(old) and new.status in DENIED:
            return [
                self.hit(
                    ctx,
                    old,
                    "Older API version allows what the newer version denies",
                    Severity.HIGH,
                    "API9:2023",
                    "CWE-285",
                    0.85,
                    pair=pair,
                    detail=detail,
                )
            ]
        if self.usable(old) and self.usable(new):
            diff = FieldDiff.compare(new.body_json, old.body_json)
            if diff.only_other:
                return [
                    self.hit(
                        ctx,
                        old,
                        "Older API version returns extra fields",
                        Severity.MEDIUM,
                        "API9:2023",
                        "CWE-213",
                        0.75,
                        pair=pair,
                        field_diff=diff,
                        detail={**detail, "extra_fields": diff.only_other[:20]},
                    )
                ]
        return []


class GlobalIdCodec:
    """Relay-style Global IDs are base64 of ``Type:key``. Decoding and building happen in code only."""

    MAX_LENGTH = 512
    SAFE = re.compile(rf"^[A-Za-z0-9+/=_-]{{1,{MAX_LENGTH}}}$")

    @classmethod
    def decode(cls, gid: str) -> tuple[str, str] | None:
        import base64
        import binascii

        if not isinstance(gid, str) or not cls.SAFE.match(gid):
            return None
        try:
            text = base64.b64decode(gid + "=" * (-len(gid) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return None
        name, sep, key = text.replace("/", ":", 1).partition(":")
        return (name, key) if sep and name and key and name.isidentifier() else None

    @staticmethod
    def encode(type_name: str, key: str) -> str:
        import base64

        return base64.b64encode(f"{type_name}:{key}".encode()).decode()

    @classmethod
    def neighbours(cls, gid: str, count: int) -> list[str]:
        """IDs next to this one (integer keys only), nearest first, never the ID itself."""
        decoded = cls.decode(gid)
        if decoded is None or not decoded[1].isdigit() or count < 1:
            return []
        name, key = decoded[0], int(decoded[1])
        steps = [s for n in range(1, count + 1) for s in (n, -n)]
        return [cls.encode(name, str(key + s)) for s in steps if key + s >= 0][:count]


class GlobalIdOracle(Oracle):
    """GraphQL ``node(id:)``: another identity reads the owner's object through its Global ID."""

    rule_id = "GVA-API-GQL-001"
    oracle_tag = "gql"

    @staticmethod
    def node(rec: ReplayRecord) -> Any:
        body = rec.body_json
        if not rec.ok or not isinstance(body, dict) or body.get("errors"):
            return None
        data = body.get("data")
        return data.get("node") if isinstance(data, dict) else None

    def evaluate(self, records: list[ReplayRecord], ctx: OracleContext) -> list[OracleHit]:
        hits = []
        owners = {r.request.object_ref: r for r in self.with_role(records, Role.GQL_OWNER)}
        for other in self.with_role(records, Role.GQL_OTHER):
            got = self.node(other)
            owner = owners.get(other.request.object_ref)
            if got in (None, {}):
                continue
            if owner is not None and self.node(owner) not in (None, {}):
                hits.append(
                    self.hit(
                        ctx,
                        other,
                        "Another identity can read the owner's object by Global ID",
                        Severity.HIGH,
                        "API1:2023",
                        "CWE-639",
                        0.9,
                        pair=ReplayPair(owner=owner, other=other),
                        field_diff=FieldDiff.compare(self.node(owner), got),
                        detail={"identity": other.request.identity},
                    )
                )
            elif owner is None:
                hits.append(
                    self.hit(
                        ctx,
                        other,
                        "Neighbouring Global ID returns an object to this identity",
                        Severity.MEDIUM,
                        "API1:2023",
                        "CWE-639",
                        0.4,
                        records=[other],
                        ambiguous=True,
                        detail={"identity": other.request.identity, "note": "ownership of this ID is unknown"},
                    )
                )
        for rec in self.with_role(records, Role.GQL_INTROSPECT):
            body = rec.body_json
            data = body.get("data") if isinstance(body, dict) else None
            if rec.ok and isinstance(data, dict) and data.get("__schema"):
                hits.append(
                    self.hit(
                        ctx,
                        rec,
                        "GraphQL introspection is enabled",
                        Severity.LOW,
                        "API8:2023",
                        "CWE-200",
                        0.9,
                        rule_id="GVA-API-GQL-002",
                        records=[rec],
                        detail={"identity": rec.request.identity},
                    )
                )
        return hits
