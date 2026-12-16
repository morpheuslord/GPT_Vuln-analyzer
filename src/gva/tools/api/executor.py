"""The replay executor: the only code in the api tool that sends HTTP.

Planners, oracles and the LLM only ever build ``ReplayRequest`` objects. This module decides
whether each one may go out (scope, safety tier, method, credential endpoints, rate, request
budget, ID-walk cap, read-only GraphQL), adds the identity's credentials itself, and records
what came back with every secret scrubbed.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import json
import os
import re
import time
from collections.abc import Awaitable, Callable, Mapping
from typing import TYPE_CHECKING, Any

import httpx

from gva.errors import ScopeViolation
from gva.scope import SafetyTier
from gva.tools.api.models import ApiInputs, ApiSpec, Identity, ReplayRecord, ReplayRequest
from gva.tools.api.spec import SpecParser

if TYPE_CHECKING:
    from gva.scope import ScopeGuard

# Re-exported so other modules can type a transport without importing the HTTP client themselves.
HttpTransport = httpx.AsyncBaseTransport
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
KEPT_HEADERS = {
    "content-type", "allow", "www-authenticate", "location", "server", "x-powered-by", "content-length",
    "access-control-allow-origin",
}
PATH_PATTERN = re.compile(r"^/(?!/)[A-Za-z0-9._~%:/\-]*$")
BAD_ENCODED = re.compile(r"%(2e|2f|5c|00|0d|0a)", re.IGNORECASE)
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
NAME_TOKEN = re.compile(r"[_A-Za-z][_0-9A-Za-z]*|[{}()]")


class ReplayRefused(ScopeViolation):
    """A replay request that policy refused. Nothing was sent."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class GraphQLGate:
    """Decides whether a GraphQL document is a plain read-only query."""

    @staticmethod
    def read_only(document: str) -> bool:
        """True only for balanced documents with no top-level ``mutation`` or ``subscription``."""
        text = re.sub(r'"""[\s\S]*?"""|"(?:\\.|[^"\\\n])*"', '""', document)
        text = re.sub(r"#[^\n]*", "", text)
        depth = 0
        seen_any = False
        for token in NAME_TOKEN.findall(text):
            seen_any = True
            if token in "{(":
                depth += 1
            elif token in "})":
                depth -= 1
                if depth < 0:
                    return False
            elif depth == 0 and token in {"mutation", "subscription"}:
                return False
        return seen_any and depth == 0


class RateLimiter:
    """Spaces requests at least ``1 / rps`` seconds apart. Clock and sleep are injectable for tests."""

    def __init__(
        self,
        rps: float,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._interval = 1.0 / max(rps, 0.001)
        self._clock = clock
        self._sleep = sleep
        self._next = 0.0

    async def acquire(self) -> None:
        now = self._clock()
        start = max(now, self._next)
        self._next = start + self._interval
        if start > now:
            await self._sleep(start - now)


class ReplayPolicy:
    """Every rule a replay request must pass. Raises ``ReplayRefused`` with the reason."""

    def __init__(self, guard: ScopeGuard, inputs: ApiInputs, spec: ApiSpec | None) -> None:
        self.guard = guard
        self.inputs = inputs
        self.spec = spec
        self.sent = 0
        self._walked: dict[tuple[str, str], set[str]] = {}

    def check(self, req: ReplayRequest, identity: Identity | None) -> None:
        if identity is None:
            raise ReplayRefused(f"unknown identity {req.identity!r}")
        self._check_path(req)
        self._check_credential_endpoint(req)
        self._check_method(req, identity)
        try:
            self.guard.check_target(self.inputs.base_url.rstrip("/") + req.path)
        except ScopeViolation as exc:
            raise ReplayRefused(f"out of scope: {exc}") from exc
        if self.sent >= self.inputs.max_requests:
            raise ReplayRefused("request budget exhausted")
        self._check_walk(req)

    def _check_path(self, req: ReplayRequest) -> None:
        if not PATH_PATTERN.match(req.path) or ".." in req.path.split("/") or BAD_ENCODED.search(req.path):
            raise ReplayRefused("unsafe path")
        for key, value in req.query.items():
            if CONTROL.search(key) or CONTROL.search(value):
                raise ReplayRefused("control characters in query")

    def _check_credential_endpoint(self, req: ReplayRequest) -> None:
        lowered = req.path.lower()
        if SpecParser.is_credential_path(req.path):
            raise ReplayRefused("credential endpoint")
        if any(extra.lower() in lowered for extra in self.inputs.extra_deny_paths if extra):
            raise ReplayRefused("path is on the operator deny list")
        if self.spec is not None:
            try:
                if self.spec.operation(req.op_id).credential_like:
                    raise ReplayRefused("credential endpoint")
            except KeyError:
                pass

    def _check_method(self, req: ReplayRequest, identity: Identity) -> None:
        method = req.method.upper()
        if req.graphql_query is not None:
            if method != "POST" or not GraphQLGate.read_only(req.graphql_query):
                raise ReplayRefused("only read-only GraphQL queries are allowed")
            return
        if method in SAFE_METHODS:
            return
        if not self.inputs.allow_state_changing:
            raise ReplayRefused("state-changing requests are not enabled")
        try:
            self.guard.check_tier(SafetyTier.INTRUSIVE)
            self.guard.check_state_changing()
        except ScopeViolation as exc:
            raise ReplayRefused(f"scope does not allow state-changing requests: {exc}") from exc
        if not identity.owned:
            raise ReplayRefused("state-changing requests need an operator-owned identity")

    def _check_walk(self, req: ReplayRequest) -> None:
        if req.object_ref is None:
            return
        walked = self._walked.setdefault((req.op_id, req.oracle), set())
        if req.object_ref not in walked and len(walked) >= self.inputs.max_id_walk:
            raise ReplayRefused("ID walk cap reached")
        walked.add(req.object_ref)


class ReplayExecutor:
    """Sends approved replays and records them. The only HTTP client in the tool."""

    MAX_READ = 256 * 1024
    MAX_RECORDED = 8 * 1024

    def __init__(
        self,
        guard: ScopeGuard,
        inputs: ApiInputs,
        spec: ApiSpec | None,
        resolve: Callable[[str], Awaitable[list[str]]],
        *,
        rps: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
        env: Mapping[str, str] | None = None,
        limiter: RateLimiter | None = None,
        policy: ReplayPolicy | None = None,
    ) -> None:
        self.policy = policy or ReplayPolicy(guard, inputs, spec)
        self.last_text = ""
        self.inputs = inputs
        self.records: list[ReplayRecord] = []
        self.refusals: list[str] = []
        self._resolve = resolve
        self._limiter = limiter or RateLimiter(rps)
        self._env = os.environ if env is None else env
        self._identities = {i.label: i for i in inputs.identities}
        self._client = httpx.AsyncClient(transport=transport, follow_redirects=False, timeout=10.0)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def execute(self, req: ReplayRequest) -> ReplayRecord:
        """Send one request if policy allows. A refusal raises ``ReplayRefused`` and is listed in ``refusals``."""
        identity = self._identities.get(req.identity)
        try:
            self.policy.check(req, identity)
            assert identity is not None  # noqa: S101 - check() already refused a missing identity
            auth = self._auth_header(identity)
            url = self.inputs.base_url.rstrip("/") + req.path
            host = httpx.URL(url).host
            await self._resolve_host(host)
        except ReplayRefused as exc:
            self.refusals.append(f"{req.method} {req.path} as {req.identity}: {exc.reason}")
            raise
        self.policy.sent += 1
        await self._limiter.acquire()
        record = await self._send(req, url, auth, identity)
        self.records.append(record)
        return record

    async def _resolve_host(self, host: str) -> None:
        try:
            ipaddress.ip_address(host)
            return
        except ValueError:
            pass
        try:
            await self._resolve(host)
        except ScopeViolation as exc:
            raise ReplayRefused(f"resolves outside scope: {exc}") from exc

    def _auth_header(self, identity: Identity) -> tuple[str, str] | None:
        if identity.kind == "anonymous" or identity.token_env is None:
            return None
        token = self._env.get(identity.token_env, "")
        if not token:
            raise ReplayRefused(f"token environment variable {identity.token_env} is not set")
        value = f"{identity.scheme} {token}" if identity.scheme else token
        return identity.header, value

    async def _send(
        self, req: ReplayRequest, url: str, auth: tuple[str, str] | None, identity: Identity
    ) -> ReplayRecord:
        headers = {"accept": "application/json", "user-agent": "gva-api-triage"}
        if auth:
            headers[auth[0]] = auth[1]
        body = {"query": req.graphql_query} if req.graphql_query is not None else req.json_body
        started = time.perf_counter()
        secrets = self._secrets(identity, auth)
        try:
            async with self._client.stream(
                req.method.upper(), url, params=req.query or None, headers=headers,
                json=body if body is not None else None,
            ) as resp:
                raw = b""
                async for chunk in resp.aiter_bytes():
                    raw += chunk
                    if len(raw) >= self.MAX_READ:
                        raw = raw[: self.MAX_READ]
                        break
                status, resp_headers = resp.status_code, dict(resp.headers)
        except httpx.HTTPError as exc:
            return ReplayRecord(request=req, error=type(exc).__name__,
                                elapsed_ms=(time.perf_counter() - started) * 1000)
        text = self._scrub(raw.decode("utf-8", errors="replace"), secrets)
        self.last_text = text
        kept = {k.lower(): self._scrub(v, secrets) for k, v in resp_headers.items() if k.lower() in KEPT_HEADERS}
        self._note_redirect(status, kept, url, req)
        return ReplayRecord(
            request=req, status=status, headers=kept, body_json=self._parse_json(text),
            body_text=text[: self.MAX_RECORDED], body_sha256=hashlib.sha256(raw).hexdigest(),
            elapsed_ms=(time.perf_counter() - started) * 1000,
        )

    def _note_redirect(self, status: int, headers: dict[str, str], url: str, req: ReplayRequest) -> None:
        location = headers.get("location")
        if 300 <= status < 400 and location:
            target = httpx.URL(url).join(location)
            self.refusals.append(f"redirect not followed: {req.path} -> host {target.host}")

    @staticmethod
    def _parse_json(text: str) -> Any:
        try:
            return json.loads(text)
        except ValueError:
            return None

    @staticmethod
    def _secrets(identity: Identity, auth: tuple[str, str] | None) -> list[str]:
        if auth is None:
            return []
        value = auth[1]
        token = value.split(" ", 1)[-1]
        forms = {value, token, json.dumps(token)[1:-1], base64.b64encode(token.encode()).decode()}
        return sorted((f for f in forms if len(f) >= 4), key=len, reverse=True)

    @staticmethod
    def _scrub(text: str, secrets: list[str]) -> str:
        for secret in secrets:
            text = text.replace(secret, "[REDACTED]")
        return text
