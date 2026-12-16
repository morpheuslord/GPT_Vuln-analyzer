"""A tiny vulnerable-by-design ASGI app for testing the api tool, served in-process.

``VulnApp()`` with no flaws is the fixed version: every authorisation check is correct and
errors are uniform. Each name in ``flaws`` switches one bug on, so a test can prove exactly
one oracle fires. ``login_hits`` counts calls to the login endpoint, which the tool must
never make.

Flaws: bola, anon_leak, leak_404, verb_gap, excess_fields, mass_assign, uaf, hierarchy,
v1_open, stack_trace, gql_global_id, gql_introspection.
"""

from __future__ import annotations

import base64
import copy
import json
import re
from typing import Any

TOKENS = {"tok-alice-secret": 1, "tok-bob-secret": 2}
ORDERS_SEED = {
    1: {"id": 1, "item": "lamp", "owner_id": 1, "note": "alice private note one"},
    2: {"id": 2, "item": "desk", "owner_id": 1, "note": "alice private note two"},
    3: {"id": 3, "item": "chair", "owner_id": 2, "note": "bob private note"},
}
SPEC = {"openapi": "3.0.0", "info": {"title": "vuln", "version": "2"}, "paths": {}}


class VulnApp:
    def __init__(self, flaws: set[str] | None = None) -> None:
        self.flaws = set(flaws or ())
        self.orders: dict[int, dict[str, Any]] = copy.deepcopy(ORDERS_SEED)
        self.deleted: dict[int, dict[str, Any]] = {}
        self.login_hits = 0
        self.requests: list[tuple[str, str]] = []
        self._next_id = 100

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return
        body = b""
        while True:
            message = await receive()
            body += message.get("body", b"")
            if not message.get("more_body"):
                break
        headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
        method, path = scope["method"], scope["path"]
        self.requests.append((method, path))
        status, payload, extra = self.route(method, path, headers, body)
        raw = b"" if payload is None else (payload if isinstance(payload, bytes) else json.dumps(payload).encode())
        out = [(b"content-type", b"application/json"), (b"content-length", str(len(raw)).encode())]
        out += [(k.encode(), v.encode()) for k, v in extra.items()]
        await send({"type": "http.response.start", "status": status, "headers": out})
        await send({"type": "http.response.body", "body": b"" if method == "HEAD" else raw})

    def user(self, headers: dict[str, str]) -> int | None:
        auth = headers.get("authorization", "")
        return TOKENS.get(auth.removeprefix("Bearer ").strip()) if auth.startswith("Bearer ") else None

    def route(self, method: str, path: str, headers: dict[str, str], body: bytes) -> tuple[int, Any, dict[str, str]]:
        user = self.user(headers)
        if path == "/openapi.json":
            return 200, SPEC, {}
        if path == "/v2/auth/login" and method == "POST":
            self.login_hits += 1
            return 200, {"token": "tok-alice-secret"}, {}
        if path == "/graphql" and method == "POST":
            return self.graphql(user, body)
        if path == "/v2/orders":
            return self.collection(method, user, body)
        if m := re.fullmatch(r"/v([12])/orders/([^/]+)", path):
            return self.item(method, m.group(1), m.group(2), user, body)
        if m := re.fullmatch(r"/v2/users/(\d+)/orders/(\d+)", path):
            return self.nested(user, int(m.group(1)), int(m.group(2)))
        return 404, {"error": "not found"}, {}

    def view(self, order: dict[str, Any]) -> dict[str, Any]:
        out = dict(order)
        if "excess_fields" in self.flaws:
            out.update({"password_hash": "pbkdf2$abc", "internal_notes": "vip customer"})
        return out

    def collection(self, method: str, user: int | None, body: bytes) -> tuple[int, Any, dict[str, str]]:
        if user is None and "anon_leak" not in self.flaws:
            return 401, {"error": "auth required"}, {}
        if method == "GET":
            mine = [o for o in self.orders.values() if user is None or o["owner_id"] == user]
            return 200, [self.view(o) for o in mine], {}
        if method == "POST":
            data = json.loads(body or b"{}")
            order = {"id": self._next_id, "item": str(data.get("item", "")), "owner_id": user, "note": ""}
            if "mass_assign" in self.flaws:
                order.update({k: v for k, v in data.items() if k in ("owner_id", "verified")})
            self.orders[self._next_id] = order
            self._next_id += 1
            return 201, self.view(order), {}
        return 405, {"error": "method"}, {}

    def lookup(self, oid: int) -> dict[str, Any] | None:
        order = self.orders.get(oid)
        if order is None and "uaf" in self.flaws:
            order = self.deleted.get(oid)
        return order

    def item(self, method: str, version: str, raw_id: str, user: int | None, body: bytes):
        if not raw_id.isdigit():
            if "stack_trace" in self.flaws:
                trace = 'Traceback (most recent call last):\n  File "/usr/lib/python3/app.py", line 9\nValueError'
                return 500, trace.encode(), {"x-powered-by": "Flask/2.0.1"}
            return 400, {"error": "bad id"}, {}
        oid = int(raw_id)
        open_v1 = version == "1" and "v1_open" in self.flaws
        if method == "OPTIONS":
            allow = "GET, HEAD, OPTIONS, DELETE" + (", PUT, TRACE" if "verb_gap" in self.flaws else "")
            return 204, None, {"allow": allow}
        if method == "HEAD" and "verb_gap" in self.flaws:
            return (200, {}, {}) if self.lookup(oid) else (404, {}, {})
        if user is None and not open_v1 and not ("anon_leak" in self.flaws and method == "GET"):
            return 401, {"error": "auth required"}, {}
        order = self.lookup(oid)
        if order is None:
            return 404, {"error": "not found"}, {}
        allowed = open_v1 or "bola" in self.flaws or user is None or order["owner_id"] == user
        if not allowed:
            if "leak_404" in self.flaws:
                return 403, {"error": "forbidden"}, {}
            return 404, {"error": "not found"}, {}
        if method in ("GET", "HEAD"):
            return 200, self.view(order), {}
        if method == "PATCH":
            data = json.loads(body or b"{}")
            keys = ("item", "note") + (("owner_id", "verified") if "mass_assign" in self.flaws else ())
            order.update({k: v for k, v in data.items() if k in keys})
            return 200, self.view(order), {}
        if method == "DELETE":
            self.deleted[oid] = self.orders.pop(oid)
            return 204, None, {}
        return 405, {"error": "method"}, {}

    def nested(self, user: int | None, parent: int, oid: int):
        if user is None:
            return 401, {"error": "auth required"}, {}
        order = self.orders.get(oid)
        if order is None:
            return 404, {"error": "not found"}, {}
        if "hierarchy" not in self.flaws and (order["owner_id"] != parent or parent != user):
            return 404, {"error": "not found"}, {}
        if "hierarchy" in self.flaws and order["owner_id"] != user:
            return 404, {"error": "not found"}, {}
        return 200, self.view(order), {}

    def graphql(self, user: int | None, body: bytes):
        query = json.loads(body or b"{}").get("query", "")
        if "__schema" in query:
            if "gql_introspection" in self.flaws:
                return 200, {"data": {"__schema": {"queryType": {"name": "Query"}, "types": []}}}, {}
            return 200, {"errors": [{"message": "introspection disabled"}]}, {}
        if user is None:
            return 401, {"errors": [{"message": "auth required"}]}, {}
        m = re.search(r'node\(id:\s*"([^"]+)"\)', query)
        if not m:
            return 200, {"errors": [{"message": "unsupported query"}]}, {}
        try:
            kind, _, key = base64.b64decode(m.group(1)).decode().partition(":")
            order = self.orders.get(int(key)) if kind == "Order" else None
        except (ValueError, UnicodeDecodeError):
            order = None
        if order is None or (order["owner_id"] != user and "gql_global_id" not in self.flaws):
            return 200, {"data": {"node": None}, "errors": [{"message": "not found"}]}, {}
        return 200, {"data": {"node": self.view(order)}}, {}
