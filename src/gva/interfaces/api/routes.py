"""HTTP routes. Thin: validation and paging here, the work happens in ``RunManager``."""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Annotated

from fastapi import APIRouter, Depends, Header, Query, Request
from sse_starlette import EventSourceResponse, ServerSentEvent

from gva.core.evidence import Severity
from gva.core.findings import Finding, Ledger, ReconciliationState
from gva.core.results import RunResult
from gva.errors import RECOVERABLE_ERRORS
from gva.interfaces.api.auth import ApiError, TokenAuth
from gva.interfaces.api.events import EventHub
from gva.interfaces.api.runs import RUN_ID_PATTERN, RunManager
from gva.interfaces.api.schemas import (
    DiffFilter,
    FindingsPage,
    HealthStatus,
    RunAccepted,
    RunState,
    RunStatus,
    ScanRequest,
    ToolInfo,
    WorkflowRunRequest,
)

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable

log = logging.getLogger(__name__)

PING_SECONDS = 15
MAX_LIMIT = 500


class FindingsQuery:
    """Filters, diff and paging for the two findings endpoints."""

    def __init__(
        self,
        offset: Annotated[int, Query(ge=0)] = 0,
        limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = 100,
        state: ReconciliationState | None = None,
        min_severity: str | None = None,
        diff: DiffFilter | None = None,
        include_hypotheses: bool = False,
    ) -> None:
        self.offset, self.limit, self.state, self.diff = offset, limit, state, diff
        self.include_hypotheses = include_hypotheses
        try:
            self.min_severity = Severity.parse(min_severity) if min_severity is not None else None
        except ValueError as exc:
            raise ApiError(422, "validation_error", "min_severity must be info, low, medium, high or critical") from exc


class ApiRoutes:
    """Builds the router for a ``RunManager``. One instance per app."""

    def __init__(
        self,
        manager: RunManager,
        auth: TokenAuth,
        health: Callable[[bool], HealthStatus],
        ping_seconds: float = PING_SECONDS,
    ) -> None:
        self.manager = manager
        self.auth = auth
        self._health = health
        self._ping = ping_seconds

    def build(self) -> APIRouter:
        guarded = APIRouter(dependencies=[Depends(self.auth)])
        guarded.add_api_route("/tools", self.tools, methods=["GET"], response_model=list[ToolInfo])
        guarded.add_api_route("/scans", self.scan, methods=["POST"], status_code=202, response_model=RunAccepted)
        guarded.add_api_route(
            "/workflows/runs", self.workflow, methods=["POST"], status_code=202, response_model=RunAccepted
        )
        guarded.add_api_route("/runs", self.runs, methods=["GET"], response_model=list[RunStatus])
        guarded.add_api_route("/runs/{run_id}", self.run, methods=["GET"], response_model=RunStatus)
        guarded.add_api_route("/runs/{run_id}/events", self.events, methods=["GET"])
        guarded.add_api_route(
            "/runs/{run_id}/findings", self.run_findings, methods=["GET"], response_model=FindingsPage
        )
        guarded.add_api_route("/findings", self.findings, methods=["GET"], response_model=FindingsPage)
        router = APIRouter()
        router.add_api_route("/health", self.health, methods=["GET"], response_model=HealthStatus)
        router.include_router(guarded)
        return router

    # ----- handlers -----

    async def health(self, request: Request) -> HealthStatus:
        return self._health(self.auth.is_authorised(request))

    async def tools(self) -> list[ToolInfo]:
        registry = self.manager.registry
        status = registry.status()
        infos = []
        for name in registry.names():
            try:
                spec = registry.get(name).spec
            except RECOVERABLE_ERRORS as exc:
                # A plugin tool that cannot even be built is left out of the list, not allowed to
                # break the endpoint; the log says which one and why.
                log.warning("tool %r left out of /tools: %s", name, exc)
                continue
            infos.append(
                ToolInfo(
                    name=name,
                    summary=spec.summary,
                    tier=spec.tier,
                    status=status.get(name, "ok"),
                    extra=spec.extra,
                    llm_enabled=spec.llm_enabled,
                    consumes_findings=spec.consumes_findings,
                    input_schema=spec.input_model.model_json_schema(),
                )
            )
        return infos

    async def scan(self, body: ScanRequest) -> RunAccepted:
        return await self.manager.start_scan(body)

    async def workflow(self, body: WorkflowRunRequest) -> RunAccepted:
        return self.manager.start_workflow(body)

    async def runs(
        self,
        state: RunState | None = None,
        kind: Annotated[str | None, Query(pattern="^(tool|workflow)$")] = None,
        offset: Annotated[int, Query(ge=0)] = 0,
        limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = 50,
    ) -> list[RunStatus]:
        return self.manager.list(state, kind, offset, limit)

    async def run(self, run_id: str) -> RunStatus:
        return self.manager.get(run_id).status()

    async def events(self, run_id: str, last_event_id: Annotated[str | None, Header()] = None) -> EventSourceResponse:
        record = self.manager.get(run_id)
        after = int(last_event_id) if last_event_id and last_event_id.isdigit() and len(last_event_id) < 12 else 0
        return EventSourceResponse(
            self._frames(record.hub, after), ping=self._ping, ping_message_factory=self._ping_frame
        )

    async def run_findings(self, run_id: str, query: Annotated[FindingsQuery, Depends()]) -> FindingsPage:
        return await self._page(run_id, query)

    async def findings(
        self,
        query: Annotated[FindingsQuery, Depends()],
        name: Annotated[str | None, Query(min_length=1, max_length=200)] = None,
        run_id: Annotated[str | None, Query(max_length=200)] = None,
    ) -> FindingsPage:
        if run_id is None:
            if name is None:
                raise ApiError(400, "config_error", "give name or run_id")
            run_id = await asyncio.to_thread(self.manager.db.last_run_id, name)
            if run_id is None:
                raise ApiError(404, "not_found", "no recorded run with that name")
        return await self._page(run_id, query)

    # ----- helpers -----

    @staticmethod
    def _ping_frame() -> ServerSentEvent:
        """The keep-alive comment, ``: ping``, as the contract documents it."""
        return ServerSentEvent(comment="ping")

    @staticmethod
    async def _frames(hub: EventHub, after: int) -> AsyncIterator[ServerSentEvent]:
        async for seq, event, missed in hub.stream(after):
            if missed:
                yield ServerSentEvent(comment=f"gap: {missed} events dropped")
            yield ServerSentEvent(data=event.model_dump_json(), event=event.kind, id=str(seq))

    async def _page(self, run_id: str, query: FindingsQuery) -> FindingsPage:
        if not RUN_ID_PATTERN.match(run_id):
            raise ApiError(404, "not_found", "no such run")
        db = self.manager.db
        record = self.manager.find(run_id)
        if record is not None and record.active:
            raise ApiError(409, "run_not_finished", "the run has not finished yet")
        if record is not None:
            name, items = record.name, list(record.findings)
        else:
            # Not in this server's memory (older, or from the CLI): serve what the database kept.
            stored_name = await asyncio.to_thread(db.run_name, run_id)
            if stored_name is None:
                raise ApiError(404, "not_found", "no such run")
            name, items = stored_name, await asyncio.to_thread(db.load, run_id)
        if query.diff is not None:
            items = await self._diff(run_id, name, items, query.diff)
        items = self._filter(items, query)
        total = len(items)
        window = items[query.offset : query.offset + query.limit]
        nxt = query.offset + query.limit
        hypotheses = list(record.hypotheses) if record is not None and query.include_hypotheses else []
        return FindingsPage(
            run_id=run_id,
            total=total,
            offset=query.offset,
            limit=query.limit,
            next_offset=nxt if nxt < total else None,
            diff=query.diff,
            min_severity=query.min_severity,
            items=window,
            hypotheses=hypotheses,
        )

    async def _diff(self, run_id: str, name: str, items: list[Finding], which: DiffFilter) -> list[Finding]:
        """Findings of one run that are new/unchanged, or those of the previous run that are resolved."""
        db = self.manager.db
        previous = await asyncio.to_thread(db.last_run_id, name, run_id)
        now = datetime.now(UTC)
        stand_in = RunResult(
            run_id=run_id,
            kind="tool",
            name=name,
            started=now,
            finished=now,
            ledger=Ledger(run_id=run_id, findings=items, hypotheses=[], errors={}),
            reports=[],
            errors={},
        )
        result = await asyncio.to_thread(db.diff, stand_in, previous)
        return list(getattr(result, which))

    @staticmethod
    def _filter(items: list[Finding], query: FindingsQuery) -> list[Finding]:
        picked = [
            f
            for f in items
            if (query.state is None or f.state == query.state)
            and (query.min_severity is None or f.severity >= query.min_severity)
        ]
        return sorted(picked, key=lambda f: (-int(f.severity), f.fingerprint))
