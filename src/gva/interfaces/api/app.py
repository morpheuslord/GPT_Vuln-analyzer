"""The FastAPI application factory for ``gva serve``."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Awaitable, Callable, MutableMapping
from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.cors import CORSMiddleware

from gva import __version__
from gva.errors import GVAError
from gva.interfaces.api.auth import ApiError, BindPolicy, TokenAuth
from gva.interfaces.api.routes import ApiRoutes
from gva.interfaces.api.runs import ErrorMapper, GuardFactory, RunManager
from gva.interfaces.api.schemas import ErrorBody, HealthStatus
from gva.interfaces.api.static import StaticUI
from gva.scope import ScopeGuard

if TYPE_CHECKING:
    from gva.core.run import EventBus, Runner
    from gva.core.tool import ToolRegistry
    from gva.settings import Settings
    from gva.store.findings_db import FindingsDB
    from gva.workflow.engine import WorkflowEngine

MAX_BODY_BYTES = 1024 * 1024
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:",
}

Scope_ = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[MutableMapping[str, Any]]]
Send = Callable[[MutableMapping[str, Any]], Awaitable[None]]


class _BodyTooLarge(Exception):
    pass


class RequestGuard:
    """ASGI middleware: caps request bodies and adds security headers to every response."""

    def __init__(self, app: Callable[..., Awaitable[None]], max_body: int = MAX_BODY_BYTES) -> None:
        self.app = app
        self.max_body = max_body

    async def __call__(self, scope: Scope_, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = dict(scope["headers"]).get(b"content-length", b"0")
        if declared.isdigit() and int(declared) > self.max_body:
            await self._too_large(scope, receive, send)
            return
        seen = 0

        async def limited() -> MutableMapping[str, Any]:
            nonlocal seen
            message = await receive()
            seen += len(message.get("body", b""))
            if seen > self.max_body:
                raise _BodyTooLarge
            return message

        async def with_headers(message: MutableMapping[str, Any]) -> None:
            if message["type"] == "http.response.start":
                names = {k.lower() for k, _ in message["headers"]}
                for key, value in SECURITY_HEADERS.items():
                    if key.lower().encode() not in names:
                        message["headers"].append((key.encode(), value.encode()))
            await send(message)

        try:
            await self.app(scope, limited, with_headers)
        except _BodyTooLarge:
            await self._too_large(scope, receive, send)

    @staticmethod
    async def _too_large(scope: Scope_, receive: Receive, send: Send) -> None:
        body = ErrorBody(code="payload_too_large", detail="request body too large")
        await JSONResponse(body.model_dump(), status_code=413, headers=SECURITY_HEADERS)(scope, receive, send)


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
        providers_usable: Callable[[], list[str]] | None = None,
        max_concurrent: int = 4,
        max_body: int = MAX_BODY_BYTES,
    ) -> None:
        self.settings = settings
        self.auth = TokenAuth(settings.api_token)
        extra: dict[str, Any] = {"bus_factory": bus_factory} if bus_factory else {}
        self.manager = RunManager(
            settings,
            runner,
            engine,
            db,
            registry,
            guard_factory=guard_factory,
            max_concurrent=max_concurrent,
            workflow_root=workflow_root,
            **extra,
        )
        self._providers_usable = providers_usable or (lambda: [])
        self._max_body = max_body
        self._static = StaticUI(static_dir) if static_dir is not None else StaticUI()
        self._cors = cors_origins or []

    def health(self, detailed: bool) -> HealthStatus:
        needs_auth = self.auth.required
        if not detailed:
            return HealthStatus(status="ok", version=__version__, auth_required=needs_auth)
        tools = self.manager.registry.status()
        usable = self._providers_usable()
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
        app.add_api_route(
            "/openapi.json", self._openapi, methods=["GET"], include_in_schema=False, dependencies=[self._auth_dep()]
        )
        app.include_router(ApiRoutes(self.manager, self.auth, self.health).build())
        if self._static.available:
            app.include_router(self._static.build())
        self._register_errors(app)
        if self._cors:
            app.add_middleware(CORSMiddleware, allow_origins=self._cors, allow_headers=["Authorization", "Content-Type"])
        app.add_middleware(RequestGuard, max_body=self._max_body)
        return app

    def _auth_dep(self) -> Any:
        from fastapi import Depends

        return Depends(self.auth)

    async def _openapi(self, request: Request) -> JSONResponse:
        return JSONResponse(request.app.openapi())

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
            detail = "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors())
            return reply(422, "validation_error", detail)

        @app.exception_handler(StarletteHTTPException)
        async def http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
            code = "not_found" if exc.status_code == 404 else "http_error"
            return reply(exc.status_code, code, str(exc.detail))

        @app.exception_handler(Exception)
        async def crash(_: Request, exc: Exception) -> JSONResponse:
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

    ``host`` (default ``127.0.0.1``) is only used for that bind check; ``uvicorn`` is told
    the real host by ``gva serve``.
    """
    BindPolicy.check(options.pop("host", "127.0.0.1"), settings.api_token)
    return ApiApp(settings, runner, engine, db, registry, **options).build()


def export_openapi(app: FastAPI) -> str:
    """The OpenAPI document as stable, sorted JSON (what the docs publish)."""
    return json.dumps(app.openapi(), indent=2, sort_keys=True) + "\n"
