"""Static spec checks. No traffic is sent; every hit comes from the spec text alone."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from pydantic import BaseModel, Field

from gva.core.evidence import Severity
from gva.tools.api.models import ApiSpec, Operation

SENSITIVE_NAME = re.compile(
    r"(password|passwd|hash|secret|token|ssn|card_?number|cvv|iban|api_?key|salt|private_?key|internal)", re.IGNORECASE
)
PAGING_PARAMS = {"limit", "per_page", "page_size", "pagesize", "size", "first", "top", "max"}
WRITE_METHODS = {"POST", "PUT", "PATCH"}


class LintHit(BaseModel):
    rule_id: str
    op_id: str | None = None
    title: str
    detail: str = ""
    severity: Severity
    owasp: str
    cwe: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class SpecLinter:
    """Runs the ``GVA-API-LINT-*`` rules over a parsed spec."""

    def __init__(self, spec: ApiSpec) -> None:
        self.spec = spec

    def run(self) -> list[LintHit]:
        """All hits, sorted by rule then operation so reports are stable."""
        hits = [*self._global_rules()]
        for op in self.spec.operations:
            hits.extend(self._operation_rules(op))
        return sorted(hits, key=lambda h: (h.rule_id, h.op_id or ""))

    @staticmethod
    def walk_properties(schema: Any, depth: int = 0) -> Iterator[tuple[str, dict[str, Any]]]:
        """Yield (dotted name, sub-schema) for every property, descending into objects and arrays."""
        if not isinstance(schema, dict) or depth > 6:
            return
        items = schema.get("items")
        if isinstance(items, dict):
            yield from SpecLinter.walk_properties(items, depth + 1)
        props = schema.get("properties")
        if isinstance(props, dict):
            for name, sub in props.items():
                if isinstance(sub, dict):
                    yield str(name), sub
                    for child, grand in SpecLinter.walk_properties(sub, depth + 1):
                        yield f"{name}.{child}", grand

    def _hit(
        self, rule: str, op: Operation | None, title: str, sev: Severity, owasp: str, cwe: str, **ev: Any
    ) -> LintHit:
        return LintHit(
            rule_id=rule, op_id=op.op_id if op else None, title=title, severity=sev, owasp=owasp, cwe=cwe, evidence=ev
        )

    def _global_rules(self) -> list[LintHit]:
        spec, hits = self.spec, []
        if (
            spec.kind == "openapi"
            and spec.operations
            and not spec.security_schemes
            and not any(o.secured for o in spec.operations)
        ):
            hits.append(
                self._hit(
                    "GVA-API-LINT-001", None, "No security scheme defined", Severity.MEDIUM, "API2:2023", "CWE-306"
                )
            )
        for url in spec.servers:
            if url.lower().startswith("http://"):
                hits.append(
                    self._hit(
                        "GVA-API-LINT-009",
                        None,
                        "Server URL uses plain http",
                        Severity.LOW,
                        "API8:2023",
                        "CWE-319",
                        server=url,
                    )
                )
        return hits

    def _operation_rules(self, op: Operation) -> list[LintHit]:
        spec, hits = self.spec, []
        if spec.kind != "openapi":
            return hits
        if any(o.secured for o in spec.operations) and not op.secured and not op.credential_like:
            hits.append(
                self._hit(
                    "GVA-API-LINT-002",
                    op,
                    "Operation has no security requirement while others do",
                    Severity.MEDIUM,
                    "API2:2023",
                    "CWE-306",
                )
            )
        for param in op.path_params:
            if param.name == op.object_param and param.type == "integer":
                hits.append(
                    self._hit(
                        "GVA-API-LINT-003",
                        op,
                        "Object ID is a sequential integer",
                        Severity.LOW,
                        "API1:2023",
                        "CWE-639",
                        param=param.name,
                    )
                )
        if op.method in WRITE_METHODS and op.request_schema:
            schema = op.request_schema
            if schema.get("type", "object") == "object" and schema.get("additionalProperties") is not False:
                hits.append(
                    self._hit(
                        "GVA-API-LINT-004",
                        op,
                        "Request schema accepts unknown properties",
                        Severity.LOW,
                        "API3:2023",
                        "CWE-915",
                    )
                )
            read_only = sorted(n for n, s in self.walk_properties(schema) if s.get("readOnly") is True)
            if read_only:
                hits.append(
                    self._hit(
                        "GVA-API-LINT-005",
                        op,
                        "Writable schema contains readOnly fields",
                        Severity.MEDIUM,
                        "API3:2023",
                        "CWE-915",
                        fields=read_only,
                    )
                )
            unbounded = sorted(
                n
                for n, s in self.walk_properties(schema)
                if (s.get("type") == "string" and "maxLength" not in s and "enum" not in s)
                or (s.get("type") == "array" and "maxItems" not in s)
            )
            if unbounded:
                hits.append(
                    self._hit(
                        "GVA-API-LINT-010",
                        op,
                        "Unbounded strings or arrays in request",
                        Severity.LOW,
                        "API4:2023",
                        "CWE-770",
                        fields=unbounded[:20],
                    )
                )
        sensitive = sorted(
            {
                n
                for s in op.response_schemas.values()
                for n, _ in self.walk_properties(s)
                if SENSITIVE_NAME.search(n.split(".")[-1])
            }
        )
        if sensitive:
            hits.append(
                self._hit(
                    "GVA-API-LINT-006",
                    op,
                    "Response schema exposes sensitive-looking fields",
                    Severity.MEDIUM,
                    "API3:2023",
                    "CWE-213",
                    fields=sensitive,
                )
            )
        if op.secured and not ({"401", "403"} & set(op.response_schemas)) and op.response_schemas:
            hits.append(
                self._hit(
                    "GVA-API-LINT-007",
                    op,
                    "Secured operation documents no 401 or 403",
                    Severity.INFO,
                    "API2:2023",
                    "CWE-287",
                )
            )
        if op.method == "GET" and op.object_param is None and self._returns_array(op):
            if not ({p.name.lower() for p in op.query_params} & PAGING_PARAMS):
                hits.append(
                    self._hit(
                        "GVA-API-LINT-008",
                        op,
                        "List operation has no limit parameter",
                        Severity.LOW,
                        "API4:2023",
                        "CWE-770",
                    )
                )
        return hits

    @staticmethod
    def _returns_array(op: Operation) -> bool:
        return any(s.get("type") == "array" for s in op.response_schemas.values())
