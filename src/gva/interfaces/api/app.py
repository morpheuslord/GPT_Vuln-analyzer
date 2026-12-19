"""The FastAPI application factory for ``gva serve``."""

from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator, Awaitable, Callable, MutableMapping
from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from gva import __version__
from gva.core.run import EventBus
from gva.errors import RECOVERABLE_ERRORS, ConfigError, GVAError
from gva.interfaces.api.auth import ApiError, BindPolicy, TokenAuth
from gva.interfaces.api.routes import PING_SECONDS, ApiRoutes
from gva.interfaces.api.runs import ErrorMapper, GuardFactory, RunManager
from gva.interfaces.api.schemas import ErrorBody, HealthStatus
from gva.interfaces.api.static import StaticUI
from gva.scope import ScopeGuard

if TYPE_CHECKING:
    from gva.core.run import Runner
    from gva.core.tool import ToolRegistry
    from gva.settings import Settings
    from gva.store.findings_db import FindingsDB
    from gva.workflow.engine import WorkflowEngine

log = logging.getLogger(__name__)

MAX_BODY_BYTES = 1024 * 1024
# Host headers a tokenless (loopback-only) server answers to, as Starlette parses them.
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "[::1]")
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:",
}

AsgiScope = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[MutableMapping[str, Any]]]
Send = Callable[[MutableMapping[str, Any]], Awaitable[None]]


class RequestGuard:
    """ASGI middleware in front of every route.

    - Caps request bodies at ``max_body`` bytes, whether the client declares a length or sends
      the body in chunks, answering 413 either way. The body is read here and handed on in one
      piece, so no route ever sees a partial body.
    - With ``require_json`` (a server with no token), refuses a state-changing request unless it
      says ``Content-Type: application/json``. Browsers can only send that type cross-site after
      a CORS preflight, which this server does not grant, so a web page the user happens to visit
      cannot start scans on a tokenless loopback server.
    - Adds the security headers to every response.
    """

    BODY_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

    def __init__(
        self, app: Callable[..., Awaitable[None]], max_body: int = MAX_BODY_BYTES, require_json: bool = False
    ) -> None:
        self.app = app
        self.max_body = max_body
        self.require_json = require_json

    async def __call__(self, scope: AsgiScope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = dict(scope["headers"])
        declared = headers.get(b"content-length", b"")
        if declared.isdigit() and int(declared) > self.max_body:
            await self._reject(scope, receive, send, 413, "payload_too_large", "request body too large")
            return
        if self.require_json and scope["method"] in self.BODY_METHODS and not self._is_json(headers):
            await self._reject(
                scope, receive, send, 415, "unsupported_media_type", "send Content-Type: application/json"
            )
            return
        body = bytearray()
        more = True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return  # the client left before sending its body; there is nobody to answer
            body += message.get("body", b"")
            more = bool(message.get("more_body", False))
            if len(body) > self.max_body:
                await self._reject(scope, receive, send, 413, "payload_too_large", "request body too large")
                return
        replayed = False

        async def replay() -> MutableMapping[str, Any]:
            # First the whole body, then whatever the client does next (for SSE: disconnect).
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        async def with_headers(message: MutableMapping[str, Any]) -> None:
            if message["type"] == "http.response.start":
                message["headers"] = list(message.get("headers", []))
                names = {k.lower() for k, _ in message["headers"]}
                for key, value in SECURITY_HEADERS.items():
                    if key.lower().encode() not in names:
                        message["headers"].append((key.encode(), value.encode()))
            await send(message)

        await self.app(scope, replay, with_headers)

    @staticmethod
    def _is_json(headers: dict[bytes, bytes]) -> bool:
        media_type = headers.get(b"content-type", b"").split(b";", 1)[0].strip().lower()
        return media_type == b"application/json"

    @staticmethod
    async def _reject(scope: AsgiScope, receive: Receive, send: Send, status: int, code: str, detail: str) -> None:
        body = ErrorBody(code=code, detail=detail)
        await JSONResponse(body.model_dump(), status_code=status, headers=SECURITY_HEADERS)(scope, receive, send)


class ApiApp:
    """Wires settings, collaborators, auth, routes and error handling into a FastAPI app."""

    def __init__(
        self,
        settings: Settings,
        runner: Runner,
        engine: WorkflowEngine,
        db: FindingsDB,
        registry: ToolRegistry,
        *,
        guard_factory: GuardFactory = ScopeGuard,
        bus_factory: Callable[[], EventBus] | None = None,
        static_dir: Path | None = None,
        workflow_root: Path | None = None,
        cors_origins: list[str] | None = None,
        allowed_hosts: list[str] | None = None,
        bind_host: str = "127.0.0.1",
        providers_usable: Callable[[], list[str]] | None = None,
        max_concurrent: int = 4,
        max_body: int = MAX_BODY_BYTES,
        sse_ping_seconds: float = PING_SECONDS,
    ) -> None:
        self.settings = settings
        self.auth = TokenAuth(settings.api_token)
        self.manager = RunManager(
            settings,
            runner,
            engine,
            db,
            registry,
            guard_factory=guard_factory,
            bus_factory=bus_factory or EventBus,
            max_concurrent=max_concurrent,
            workflow_root=workflow_root,
        )
        self._providers_usable = providers_usable or (lambda: [])
        self._max_body = max_body
        self._ping = sse_ping_seconds
        self._static = StaticUI(static_dir) if static_dir is not None else StaticUI()
        self._cors = list(cors_origins or [])
        if "*" in self._cors and self.auth.required:
            raise ConfigError("refusing CORS origin '*' while a token is configured")
        self._hosts = allowed_hosts if allowed_hosts is not None else self._default_hosts(bind_host)

    def _default_hosts(self, bind_host: str) -> list[str]:
        """Host headers the server answers to.

        Without a token the server is loopback-only, so only loopback names are accepted: a
        DNS-rebinding page whose hostname suddenly resolves to 127.0.0.1 still sends its own
        hostname and is refused. With a token, requests cannot do anything without it, so any
        Host is accepted (the server may sit behind a proxy or be reached by LAN address).
        """
        if self.auth.required:
            return ["*"]
        hosts = list(LOOPBACK_HOSTS)
        bind = bind_host.strip().lower()
        if ":" in bind and not bind.startswith("["):
            bind = f"[{bind}]"  # Starlette keeps the brackets of an IPv6 Host header
        if bind and bind not in hosts:
            hosts.append(bind)
        return hosts

    def health(self, detailed: bool) -> HealthStatus:
        needs_auth = self.auth.required
        if not detailed:
            return HealthStatus(status="ok", version=__version__, auth_required=needs_auth)
        tools = self.manager.registry.status()
        try:
            usable = self._providers_usable()
        except RECOVERABLE_ERRORS:  # a broken provider layer makes the server degraded, not unhealthy
            log.warning("could not list usable LLM providers", exc_info=True)
            usable = []
        problems = [f"tool {n}: {why}" for n, why in tools.items() if why != "ok"]
        if not usable:
            problems.append("no usable LLM provider; runs use deterministic stages only")
        return HealthStatus(
            status="degraded" if problems else "ok",
            version=__version__,
            auth_required=needs_auth,
            providers_usable=usable,
            tools=tools,
            problems=problems,
        )

    def build(self) -> FastAPI:
        @asynccontextmanager
        async def lifespan(_: FastAPI) -> AsyncIterator[None]:
            yield
            await self.manager.shutdown()

        app = FastAPI(
            title="GVA API",
            version=__version__,
            docs_url=None,
            redoc_url=None,
            openapi_url=None,
            lifespan=lifespan,
        )
        app.state.manager = self.manager
        app.add_api_route(
            "/openapi.json", self._openapi, methods=["GET"], include_in_schema=False, dependencies=[Depends(self.auth)]
        )
        app.include_router(ApiRoutes(self.manager, self.auth, self.health, ping_seconds=self._ping).build())
        if self._static.available:
            app.include_router(self._static.build())
        self._register_errors(app)
        self._document_bearer(app)
        # add_middleware wraps what is already there, so the last one added runs first.
        if self._cors:
            app.add_middleware(
                CORSMiddleware,
                allow_origins=self._cors,
                allow_methods=["GET", "POST"],
                allow_headers=["Authorization", "Content-Type", "Last-Event-ID"],
            )
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=self._hosts, www_redirect=False)
        app.add_middleware(RequestGuard, max_body=self._max_body, require_json=not self.auth.required)
        return app

    async def _openapi(self, request: Request) -> JSONResponse:
        return JSONResponse(request.app.openapi())

    @staticmethod
    def _document_bearer(app: FastAPI) -> None:
        """Describe the bearer token in the OpenAPI document.

        The token is optional when the server runs without one, so every guarded operation
        lists bearer auth *or* nothing; ``/health`` never needs it.
        """
        generate = app.openapi

        def openapi() -> dict[str, Any]:
            schema = generate()
            schemes = schema.setdefault("components", {}).setdefault("securitySchemes", {})
            if "bearerAuth" not in schemes:
                schemes["bearerAuth"] = {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "GVA_API_TOKEN. Required on every route except /health when the server has one.",
                }
                schema["security"] = [{"bearerAuth": []}, {}]
                health = schema.get("paths", {}).get("/health", {}).get("get")
                if health is not None:
                    health["security"] = []
            return schema

        app.openapi = openapi  # type: ignore[method-assign]

    @staticmethod
    def _register_errors(app: FastAPI) -> None:
        def reply(status: int, code: str, detail: str, headers: dict[str, str] | None = None) -> JSONResponse:
            body = ErrorBody(code=code, detail=ErrorMapper.clean(detail))
            return JSONResponse(body.model_dump(), status_code=status, headers=headers)

        @app.exception_handler(ApiError)
        async def api_error(_: Request, exc: ApiError) -> JSONResponse:
            return reply(exc.status, exc.code, exc.detail, exc.headers)

        @app.exception_handler(GVAError)
        async def gva_error(_: Request, exc: GVAError) -> JSONResponse:
            status, code = ErrorMapper.classify(exc)
            return reply(status, code, str(exc))

        @app.exception_handler(RequestValidationError)
        async def invalid(_: Request, exc: RequestValidationError) -> JSONResponse:
            return reply(422, "validation_error", ErrorMapper.validation_detail(exc.errors()))

        @app.exception_handler(StarletteHTTPException)
        async def http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
            code = "not_found" if exc.status_code == 404 else "http_error"
            return reply(exc.status_code, code, str(exc.detail))

        @app.exception_handler(Exception)
        async def crash(_: Request, _exc: Exception) -> JSONResponse:
            return reply(500, "internal_error", "internal error")


def create_app(
    settings: Settings,
    runner: Runner,
    engine: WorkflowEngine,
    db: FindingsDB,
    registry: ToolRegistry,
    **options: Any,
) -> FastAPI:
    """Build the API app. Refuses to start without a token on a non-loopback bind.

    ``host`` (default ``127.0.0.1``) is used for that bind check and to accept its own name in
    the ``Host`` header; ``uvicorn`` is told the real host by ``gva serve``.
    """
    host = options.pop("host", "127.0.0.1")
    BindPolicy.check(host, settings.api_token)
    return ApiApp(settings, runner, engine, db, registry, bind_host=host, **options).build()


def export_openapi(app: FastAPI) -> str:
    """The OpenAPI document as stable, sorted JSON (what the docs publish)."""
    return json.dumps(app.openapi(), indent=2, sort_keys=True) + "\n"
