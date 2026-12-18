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
from urllib.parse import quote

import httpx
from pydantic import SecretStr

from gva.errors import GVAError, ScopeViolation
from gva.scope import SafetyTier
from gva.tools.api.models import ApiInputs, ApiSpec, Identity, ReplayRecord, ReplayRequest
from gva.tools.api.spec import SpecParser

if TYPE_CHECKING:
    from gva.scope import ScopeGuard

# Re-exported so other modules can type a transport without importing the HTTP client themselves.
HttpTransport = httpx.AsyncBaseTransport
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
# TRACE, CONNECT and made-up verbs are never sent, whatever the gates say.
KNOWN_METHODS = SAFE_METHODS | {"POST", "PUT", "PATCH", "DELETE"}
KEPT_HEADERS = {
    "content-type",
    "allow",
    "www-authenticate",
    "location",
    "server",
    "x-powered-by",
    "content-length",
    "access-control-allow-origin",
}
PATH_PATTERN = re.compile(r"^/(?!/)[A-Za-z0-9._~%:/\-]*$")
BAD_ENCODED = re.compile(r"%(2e|2f|5c|00|0d|0a)", re.IGNORECASE)
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
NAME_TOKEN = re.compile(r"[_A-Za-z][_0-9A-Za-z]*|[{}()]")
# Where a Location header httpx cannot parse is parked, so the reply is still recorded (see _park_bad_location).
PARKED_LOCATION = "x-gva-unparsed-location"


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

    def _is_graphql_path(self, path: str) -> bool:
        return self.inputs.graphql_path is not None and path == self.inputs.graphql_path

    def _check_method(self, req: ReplayRequest, identity: Identity) -> None:
        method = req.method.upper()
        if method not in KNOWN_METHODS:
            raise ReplayRefused(f"method {req.method[:16]!r} is never sent")
        if req.graphql_query is not None:
            # A GraphQL body only goes to the operator's GraphQL endpoint: on any other path a POST with
            # {"query": ...} would be an ordinary state-changing write that skipped the gates below.
            if not self._is_graphql_path(req.path):
                raise ReplayRefused("GraphQL documents may only be sent to the configured graphql_path")
            if method != "POST" or not GraphQLGate.read_only(req.graphql_query):
                raise ReplayRefused("only read-only GraphQL queries are allowed")
            return
        if method in SAFE_METHODS:
            # Some servers run a mutation sent as GET /graphql?query=..., so the same gate applies there.
            documents = [v for k, v in req.query.items() if k.lower() == "query"]
            if self._is_graphql_path(req.path) and not all(GraphQLGate.read_only(d) for d in documents):
                raise ReplayRefused("only read-only GraphQL queries are allowed")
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
    MAX_HEADER = 512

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
        self._client = httpx.AsyncClient(
            transport=transport,
            follow_redirects=False,
            timeout=10.0,
            event_hooks={"response": [self._park_bad_location]},
        )

    @staticmethod
    async def _park_bad_location(response: httpx.Response) -> None:
        """Move a malformed Location header out of httpx's way.

        httpx parses Location even with redirects off, and a hostile one raises before the reply reaches us.
        Parking it under another name keeps the status and body; ``_send`` puts it back for the redirect note.
        """
        location = response.headers.get("location")
        if location is None:
            return
        try:
            httpx.URL(location)
        except httpx.InvalidURL:
            del response.headers["location"]
            response.headers[PARKED_LOCATION] = location

    async def aclose(self) -> None:
        await self._client.aclose()

    async def execute(self, req: ReplayRequest) -> ReplayRecord:
        """Send one request if policy allows. A refusal raises ``ReplayRefused`` and is listed in ``refusals``."""
        identity = self._identities.get(req.identity)
        self.last_text = ""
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
        record = await self._send(req, url, auth)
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
        except GVAError as exc:
            # An unresolvable name cannot be checked against the scope, so nothing is sent.
            raise ReplayRefused(f"could not resolve the target host: {type(exc).__name__}") from exc

    def _auth_header(self, identity: Identity) -> tuple[str, SecretStr] | None:
        """The identity's auth header, read from its environment variable at send time and kept as a SecretStr."""
        if identity.kind == "anonymous" or identity.token_env is None:
            return None
        token = self._env.get(identity.token_env, "")
        if not token:
            raise ReplayRefused(f"token environment variable {identity.token_env} is not set")
        value = f"{identity.scheme} {token}" if identity.scheme else token
        return identity.header, SecretStr(value)

    async def _send(self, req: ReplayRequest, url: str, auth: tuple[str, SecretStr] | None) -> ReplayRecord:
        headers = {"accept": "application/json", "user-agent": "gva-api-triage"}
        if auth:
            headers[auth[0]] = auth[1].get_secret_value()
        body = {"query": req.graphql_query} if req.graphql_query is not None else req.json_body
        started = time.perf_counter()
        secrets = self._secrets(auth)
        try:
            async with self._client.stream(
                req.method.upper(),
                url,
                params=req.query or None,
                headers=headers,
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
            return ReplayRecord(
                request=req, error=type(exc).__name__, elapsed_ms=(time.perf_counter() - started) * 1000
            )
        finally:
            headers.clear()  # drop the live credential as soon as the request is done
        text = self._scrub(raw.decode("utf-8", errors="replace"), secrets)
        parsed, text = self._parse_json(text, secrets)
        self.last_text = text
        kept = {
            k.lower(): self._scrub(v, secrets)[: self.MAX_HEADER]
            for k, v in resp_headers.items()
            if k.lower() in KEPT_HEADERS
        }
        if PARKED_LOCATION in resp_headers:
            kept["location"] = self._scrub(resp_headers[PARKED_LOCATION], secrets)[: self.MAX_HEADER]
        self._note_redirect(status, kept, url, req)
        return ReplayRecord(
            request=req,
            status=status,
            headers=kept,
            body_json=parsed,
            body_text=text[: self.MAX_RECORDED],
            body_sha256=hashlib.sha256(text.encode()).hexdigest(),
            elapsed_ms=(time.perf_counter() - started) * 1000,
        )

    def _note_redirect(self, status: int, headers: dict[str, str], url: str, req: ReplayRequest) -> None:
        """Redirects are never followed. Note where one pointed and whether that place is in scope."""
        location = headers.get("location")
        if not (300 <= status < 400 and location):
            return
        try:
            target = httpx.URL(url).join(location)
        except (httpx.InvalidURL, ValueError, TypeError):
            self.refusals.append(f"redirect not followed: {req.path} -> unparseable Location header")
            return
        try:
            self.policy.guard.check_target(str(target.copy_with(query=None, fragment=None)))
            verdict = "in scope"
        except ScopeViolation:
            verdict = "out of scope"
        self.refusals.append(f"redirect not followed: {req.path} -> host {target.host[:253]} ({verdict})")

    @classmethod
    def _parse_json(cls, text: str, secrets: list[str]) -> tuple[Any, str]:
        """Parse a JSON body, refusing absurd nesting, and scrub secrets the JSON escaping hid from the text scrub.

        A token written with JSON ``\\u`` escapes survives a plain text replace but shows up once parsed. When that
        happens the recorded text is rebuilt from the scrubbed JSON so neither copy keeps the token.
        """
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            return None, text
        if ReplayRecord.too_deep(data):
            return None, text
        clean = cls._scrub_json(data, secrets)
        if clean != data:
            text = json.dumps(clean, ensure_ascii=False)
        return clean, text

    @classmethod
    def _scrub_json(cls, node: Any, secrets: list[str]) -> Any:
        if isinstance(node, str):
            return cls._scrub(node, secrets)
        if isinstance(node, dict):
            return {cls._scrub(str(k), secrets): cls._scrub_json(v, secrets) for k, v in node.items()}
        if isinstance(node, list):
            return [cls._scrub_json(v, secrets) for v in node]
        return node

    @staticmethod
    def _secrets(auth: tuple[str, SecretStr] | None) -> list[str]:
        """Every spelling of the credential a server might echo: raw, bare token, JSON-escaped, URL-quoted, base64."""
        if auth is None:
            return []
        value = auth[1].get_secret_value()
        token = value.split(" ", 1)[-1]
        encoded = base64.b64encode(token.encode()).decode()
        forms = {value, token, json.dumps(token)[1:-1], quote(token, safe=""), encoded}
        return sorted((f for f in forms if len(f) >= 4), key=len, reverse=True)

    @staticmethod
    def _scrub(text: str, secrets: list[str]) -> str:
        for secret in secrets:
            text = text.replace(secret, "[REDACTED]")
        return text
