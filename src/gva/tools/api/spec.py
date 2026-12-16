"""Reads OpenAPI 3, Swagger 2 and GraphQL introspection documents into an ``ApiSpec``.

Specs come from the target, so they are hostile input: size, node count, nesting depth and
``$ref`` depth are all capped, circular references stop instead of looping, and only local
``#/`` references are followed.
"""

from __future__ import annotations

import json
import re
from typing import Any

import yaml

from gva.errors import ConfigError
from gva.tools.api.models import ApiSpec, Operation, ParamInfo

HTTP_METHODS = ("get", "put", "post", "delete", "patch", "head", "options")
CREDENTIAL_PATTERN = re.compile(
    r"(login|signin|sign-in|logout|token|oauth|authorize|password|passwd|reset|forgot|mfa|otp|2fa|session"
    r"|refresh|register|signup)",
    re.IGNORECASE,
)
VERSION_SEGMENT = re.compile(r"^(v\d+(\.\d+)*|api)$", re.IGNORECASE)


class SpecParser:
    """Turns spec text into an ``ApiSpec``. One parser instance per document."""

    MAX_CHARS = 5_000_000
    MAX_NODES = 200_000
    MAX_DEPTH = 200
    MAX_REF_DEPTH = 20

    def __init__(self) -> None:
        self._root: dict[str, Any] = {}
        self._warnings: list[str] = []

    @classmethod
    def is_credential_path(cls, path: str) -> bool:
        """True for login, token, password-reset and similar paths the tool must never touch."""
        return bool(CREDENTIAL_PATTERN.search(path))

    def parse_text(self, text: str, source: str = "spec") -> ApiSpec:
        """Parse YAML or JSON text. Bad or oversized input raises ``ConfigError``."""
        if len(text) > self.MAX_CHARS:
            raise ConfigError(f"spec too large: {source}")
        try:
            data = json.loads(text) if text.lstrip().startswith(("{", "[")) else yaml.safe_load(text)
        except (ValueError, yaml.YAMLError, RecursionError) as exc:
            raise ConfigError(f"cannot parse spec {source}: {type(exc).__name__}") from exc
        if not isinstance(data, dict):
            raise ConfigError(f"spec {source} is not an object")
        self._check_shape(data)
        if "openapi" in data or "swagger" in data:
            return self._parse_openapi(data)
        if "__schema" in data or "__schema" in (data.get("data") or {}):
            return self.from_introspection(data)
        raise ConfigError(f"spec {source} is neither OpenAPI nor GraphQL introspection")

    def _check_shape(self, data: Any) -> None:
        # Iterative walk so a nesting bomb cannot blow the Python stack.
        stack: list[tuple[Any, int]] = [(data, 0)]
        nodes = 0
        while stack:
            node, depth = stack.pop()
            nodes += 1
            if nodes > self.MAX_NODES or depth > self.MAX_DEPTH:
                raise ConfigError("spec too large or too deeply nested")
            if isinstance(node, dict):
                stack.extend((v, depth + 1) for v in node.values())
            elif isinstance(node, list):
                stack.extend((v, depth + 1) for v in node)

    def _deref(self, node: Any, depth: int = 0, seen: frozenset[str] = frozenset()) -> Any:
        """Replace local ``$ref`` objects with their targets, stopping on cycles and deep chains."""
        if depth > self.MAX_REF_DEPTH:
            return {}
        if isinstance(node, list):
            return [self._deref(n, depth + 1, seen) for n in node]
        if not isinstance(node, dict):
            return node
        ref = node.get("$ref")
        if isinstance(ref, str):
            if not ref.startswith("#/"):
                note = "remote $ref ignored"
                if note not in self._warnings:
                    self._warnings.append(note)
                return {}
            if ref in seen:
                return {"x-circular": ref}
            target: Any = self._root
            for part in ref[2:].split("/"):
                target = target.get(part.replace("~1", "/").replace("~0", "~")) if isinstance(target, dict) else None
            return self._deref(target, depth + 1, seen | {ref}) if target is not None else {}
        return {k: self._deref(v, depth + 1, seen) for k, v in node.items()}

    def _parse_openapi(self, data: dict[str, Any]) -> ApiSpec:
        self._root = data
        self._warnings = []
        swagger2 = "swagger" in data
        global_secured = bool(data.get("security"))
        operations: list[Operation] = []
        paths = data.get("paths") if isinstance(data.get("paths"), dict) else {}
        for path, item in paths.items():
            if not isinstance(item, dict) or not isinstance(path, str):
                continue
            shared = item.get("parameters") if isinstance(item.get("parameters"), list) else []
            for method in HTTP_METHODS:
                raw = item.get(method)
                if isinstance(raw, dict):
                    operations.append(self._operation(path, method, raw, shared, global_secured, swagger2))
        schemas = (data.get("definitions") if swagger2 else (data.get("components") or {}).get("schemas")) or {}
        defs = data.get("securityDefinitions") if swagger2 else (data.get("components") or {}).get("securitySchemes")
        return ApiSpec(
            kind="openapi",
            servers=self._servers(data, swagger2),
            operations=operations,
            security_schemes=sorted(str(k) for k in (defs or {})),
            read_only_fields=self._read_only(schemas),
            warnings=self._warnings,
        )

    def _servers(self, data: dict[str, Any], swagger2: bool) -> list[str]:
        if swagger2:
            host = data.get("host")
            if not isinstance(host, str):
                return []
            schemes = data.get("schemes") if isinstance(data.get("schemes"), list) else ["https"]
            return [f"{s}://{host}{data.get('basePath', '')}" for s in schemes if isinstance(s, str)]
        servers = data.get("servers") if isinstance(data.get("servers"), list) else []
        return [s["url"] for s in servers if isinstance(s, dict) and isinstance(s.get("url"), str)]

    def _read_only(self, schemas: Any) -> dict[str, list[str]]:
        found: dict[str, list[str]] = {}
        if not isinstance(schemas, dict):
            return found
        for name, schema in schemas.items():
            props = schema.get("properties") if isinstance(schema, dict) else None
            if isinstance(props, dict):
                names = sorted(str(p) for p, v in props.items() if isinstance(v, dict) and v.get("readOnly") is True)
                if names:
                    found[str(name)] = names
        return found

    def _operation(
        self, path: str, method: str, raw: dict[str, Any], shared: list[Any], global_secured: bool, swagger2: bool
    ) -> Operation:
        params = [self._deref(p) for p in [*shared, *(raw.get("parameters") or [])] if isinstance(p, (dict, list))]
        params = [p for p in params if isinstance(p, dict)]
        infos = [
            ParamInfo(
                name=str(p.get("name", "")),
                location=p.get("in") if p.get("in") in ("path", "query", "header", "cookie", "body") else "query",
                type=str((p.get("schema") or {}).get("type", p.get("type", "string"))),
                required=bool(p.get("required")),
            )
            for p in params
        ]
        request_schema = None
        if swagger2:
            body = next((p for p in params if p.get("in") == "body"), None)
            request_schema = body.get("schema") if body else None
        else:
            content = (self._deref(raw.get("requestBody")) or {}).get("content") or {}
            request_schema = self._first_schema(content)
        responses: dict[str, dict[str, Any]] = {}
        raw_responses = raw.get("responses") if isinstance(raw.get("responses"), dict) else {}
        for code, resp in raw_responses.items():
            resp = self._deref(resp)
            if not isinstance(resp, dict):
                continue
            schema = resp.get("schema") if swagger2 else self._first_schema(resp.get("content") or {})
            responses[str(code)] = schema if isinstance(schema, dict) else {}
        secured = bool(raw["security"]) if "security" in raw else global_secured
        segments = [s for s in path.split("/") if s]
        static = [s for s in segments if not s.startswith("{") and not VERSION_SEGMENT.match(s)]
        tail = segments[-1] if segments else ""
        return Operation(
            op_id=str(raw.get("operationId") or f"{method.upper()} {path}"),
            method=method.upper(),
            path=path,
            path_params=[i for i in infos if i.location == "path"],
            query_params=[i for i in infos if i.location == "query"],
            request_schema=request_schema if isinstance(request_schema, dict) else None,
            response_schemas=responses,
            secured=secured,
            tags=[str(t) for t in raw.get("tags") or [] if isinstance(raw.get("tags"), list)],
            deprecated=bool(raw.get("deprecated")),
            credential_like=self.is_credential_path(path),
            resource=static[0] if static else None,
            object_param=tail[1:-1] if tail.startswith("{") and tail.endswith("}") else None,
        )

    def _first_schema(self, content: Any) -> dict[str, Any] | None:
        if not isinstance(content, dict):
            return None
        for media in content.values():
            schema = self._deref(media.get("schema")) if isinstance(media, dict) else None
            if isinstance(schema, dict):
                return schema
        return None

    def from_introspection(self, data: dict[str, Any]) -> ApiSpec:
        """Build a spec from a GraphQL introspection result (with or without the ``data`` wrapper)."""
        schema = data.get("__schema") or (data.get("data") or {}).get("__schema")
        if not isinstance(schema, dict):
            raise ConfigError("introspection result has no __schema")
        types = {t["name"]: t for t in schema.get("types") or [] if isinstance(t, dict) and "name" in t}
        roots = {
            "query": (schema.get("queryType") or {}).get("name"),
            "mutation": (schema.get("mutationType") or {}).get("name"),
        }
        operations = []
        for kind, type_name in roots.items():
            for field in (types.get(type_name) or {}).get("fields") or []:
                name = str(field.get("name", ""))
                operations.append(
                    Operation(
                        op_id=f"{kind}.{name}",
                        method="POST",
                        path="/graphql",
                        secured=True,
                        credential_like=self.is_credential_path(name),
                        resource=name,
                    )
                )
        gql_types = {
            name: [str(f.get("name")) for f in t.get("fields") or []]
            for name, t in types.items()
            if t.get("kind") == "OBJECT" and not name.startswith("__")
        }
        return ApiSpec(kind="graphql", operations=operations, gql_types=gql_types)
