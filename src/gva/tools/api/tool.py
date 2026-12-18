"""``gva scan api``: wires collection, analysis, the evidence pack and the LLM replay broker together."""

from __future__ import annotations

import os
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, urlsplit

from pydantic import ValidationError

from gva.core.evidence import DeterministicReport, DetFinding, EvidencePack
from gva.core.findings import Claim, VerificationStatus
from gva.core.progress import ProgressReporter
from gva.core.run import RunContext
from gva.core.tool import RawObservation, Tool, ToolSpec
from gva.errors import ConfigError
from gva.scope import SafetyTier
from gva.tools.api.checks import ApiChecks
from gva.tools.api.executor import HttpTransport, RateLimiter, ReplayExecutor, ReplayRefused
from gva.tools.api.graph import DependencyGraph
from gva.tools.api.llm import ReplayBroker, ReplaySession
from gva.tools.api.models import ApiInputs, ApiObservation, ApiSpec, Identity, ReplayRecord, ReplayRequest
from gva.tools.api.planner import ProbePlanner
from gva.tools.api.spec import SpecParser
from gva.tools.api.traffic import TrafficReader

if TYPE_CHECKING:
    from pydantic_ai import Tool as AgentTool

    from gva.llm.quarantine import Quarantine

ANON = Identity(label="anon", kind="anonymous")
# Refused or failed requests are shown one by one up to this many, then summed up once.
MAX_REQUEST_WARNINGS = 20


class ApiTool(Tool[ApiInputs]):
    """Differential bug hunting in REST and GraphQL APIs that have no CVE."""

    spec = ToolSpec(
        name="api",
        summary=(
            "Triage a REST or GraphQL API: spec lint, owner-versus-other object access, anonymous access, verb "
            "consistency, existence leaks, data exposure, mass assignment, lifecycle and version diffs."
        ),
        tier=SafetyTier.SAFE_ACTIVE,
        input_model=ApiInputs,
    )

    def __init__(self, transport: HttpTransport | None = None, env: Mapping[str, str] | None = None) -> None:
        # Both are test seams: an in-process transport, and a fake environment for token lookup.
        self._transport = transport
        self._env = os.environ if env is None else env
        self.sessions: dict[str, ReplaySession] = {}
        self.brokers: dict[str, ReplayBroker] = {}

    async def collect(self, inputs: ApiInputs, ctx: RunContext) -> RawObservation:
        subject = inputs.base_url.rstrip("/")
        obs = ApiObservation(base_url=subject, inputs=inputs)
        progress = ctx.progress
        if inputs.spec_path:
            name = Path(inputs.spec_path).name
            await progress.stage(f"api: parsing spec {name}", file=name)
            obs.spec = self._load_spec(inputs.spec_path)
            operations = len(obs.spec.operations)
            await progress.stage(f"api: spec {name} has {operations} operations", file=name, operations=operations)
        if inputs.har_path:
            name = Path(inputs.har_path).name
            await progress.stage(f"api: reading traffic {name}", file=name)
            obs.traffic = TrafficReader().read(inputs.har_path)
            await progress.stage(f"api: read {len(obs.traffic)} traffic entries", file=name, entries=len(obs.traffic))
        if self._needs_contact(inputs):
            await self._probe(inputs, ctx, obs)
        else:
            obs.skipped.append("no identities, spec URL or GraphQL path: spec lint and traffic only, nothing sent")
            await progress.stage("api: no identities, spec URL or GraphQL path; nothing sent")
        spans = {f"rec:{i}": r.body_text for i, r in enumerate(obs.records) if r.body_text}
        return RawObservation(
            tool="api",
            subject=subject,
            data=obs.model_dump(mode="json"),
            untrusted_strings=spans,
            collected_at=datetime.now(UTC),
        )

    @staticmethod
    def _needs_contact(inputs: ApiInputs) -> bool:
        return bool(inputs.identities or inputs.spec_url or inputs.graphql_path)

    @staticmethod
    def _load_spec(path: Path) -> ApiSpec:
        # Read at most one byte past the parser's cap, so a huge file is refused without loading all of it.
        try:
            with Path(path).open("rb") as handle:
                data = handle.read(SpecParser.MAX_CHARS + 1)
        except OSError as exc:
            raise ConfigError(f"cannot read spec file: {exc.__class__.__name__}") from exc
        return SpecParser().parse_text(data.decode("utf-8", errors="replace"), str(path))

    async def _probe(self, inputs: ApiInputs, ctx: RunContext, obs: ApiObservation) -> None:
        guard = ctx.guard
        guard.check_tier(SafetyTier.SAFE_ACTIVE)
        if inputs.allow_state_changing:
            # Fail loudly up front rather than quietly downgrading to read-only.
            guard.check_tier(SafetyTier.INTRUSIVE)
            guard.check_state_changing()
        target = guard.check_target(inputs.base_url)
        progress = ctx.progress
        await progress.stage(f"api: resolving {target.host or target.value}", host=target.host or target.value)
        await ctx.resolve(target.host or target.value)
        if not any(i.kind == "anonymous" for i in inputs.identities):
            taken = {i.label for i in inputs.identities}
            anon = ANON if ANON.label not in taken else ANON.model_copy(update={"label": "gva-anon"})
            inputs = inputs.model_copy(update={"identities": [*inputs.identities, anon]})
        # The scope file's rate limit governs every request, the LLM's replays included.
        limiter = RateLimiter(guard.limits.requests_per_second)
        executor = ReplayExecutor(
            guard, inputs, obs.spec, ctx.resolve, transport=self._transport, env=self._env, limiter=limiter
        )
        try:
            if inputs.spec_url:
                obs.spec = await self._fetch_spec(inputs, executor, obs, progress=progress)
                executor.policy.spec = obs.spec
            await self._run_plans(inputs, executor, obs, progress=progress)
        finally:
            obs.records, obs.refusals = executor.records, executor.refusals
            await executor.aclose()
        self.sessions[obs.base_url] = ReplaySession(guard, ctx.resolve, inputs, obs.spec, limiter, executor.policy)

    async def _fetch_spec(
        self,
        inputs: ApiInputs,
        executor: ReplayExecutor,
        obs: ApiObservation,
        *,
        progress: ProgressReporter | None = None,
    ) -> ApiSpec | None:
        """Fetch the spec through the executor, so it gets the same scope, rate and size limits as any probe.

        The executor sends ``base_url + path``, so the spec URL must sit under ``base_url``; its remainder is the path.
        """
        progress = progress or ProgressReporter(None, "")
        base = inputs.base_url.rstrip("/")
        spec_url = str(inputs.spec_url)
        if not spec_url.startswith(base + "/"):
            raise ConfigError("spec_url must be on the same host as base_url and under its path")
        rest = urlsplit(spec_url[len(base) :])
        anon = next(i.label for i in inputs.identities if i.kind == "anonymous")
        request = ReplayRequest(
            op_id="spec",
            method="GET",
            path=rest.path or "/",
            query=dict(parse_qsl(rest.query)),
            identity=anon,
            oracle="spec",
            purpose="baseline",
        )
        await progress.stage(f"api: fetching spec GET {request.path}", path=request.path)
        try:
            record = await executor.execute(request)
            if not record.ok:
                raise ConfigError(f"spec_url answered {record.status or record.error}")
            spec = SpecParser().parse_text(executor.last_text, "spec_url")
        except (ReplayRefused, ConfigError) as exc:
            obs.skipped.append(f"could not load spec_url: {exc}")
            await progress.warning(f"api: could not load spec_url: {exc}")
            return obs.spec
        operations = len(spec.operations)
        await progress.stage(f"api: fetched spec has {operations} operations", operations=operations)
        return spec

    async def _run_plans(
        self,
        inputs: ApiInputs,
        executor: ReplayExecutor,
        obs: ApiObservation,
        *,
        progress: ProgressReporter | None = None,
    ) -> None:
        progress = progress or ProgressReporter(None, "")
        await progress.stage("api: planning probes")
        planner = ProbePlanner(obs.spec or ApiSpec(), DependencyGraph(obs.spec or ApiSpec()), inputs)
        plans = []
        if obs.spec is not None:
            plans += [planner.plan_read_probes(), planner.plan_hierarchy(), planner.plan_version_diff()]
            plans += [planner.plan_mass_assignment(), planner.plan_lifecycle()]
        if inputs.graphql_path:
            plans.append(planner.plan_graphql())
        planned = sum(len(requests) for requests, _ in plans)
        await progress.stage(f"api: {planned} requests planned", requests=planned, plans=len(plans))
        problems = 0
        async with progress.task("requests", planned, "requests") as task:
            for requests, skips in plans:
                obs.skipped.extend(s for s in skips if s not in obs.skipped)
                for request in requests:
                    record = await self._send(executor, request)
                    problems = await self._note(progress, executor, request, record, problems)
                    await task.advance(item=self._label(request))
                    if record is not None and request.purpose == "create":
                        follows = planner.follow_up(record)
                        if follows:
                            await task.set_total((task.total or 0) + len(follows))
                        for follow in follows:
                            follow_record = await self._send(executor, follow)
                            problems = await self._note(progress, executor, follow, follow_record, problems)
                            await task.advance(item=self._label(follow))
            sent = len(executor.records)
            refused = len(executor.refusals)
            await task.done(f"{sent} sent, {refused} refused or not followed")
        if problems > MAX_REQUEST_WARNINGS:
            await progress.warning(
                f"api: {problems - MAX_REQUEST_WARNINGS} more requests were refused or failed; the report lists them"
            )

    @staticmethod
    def _label(request: ReplayRequest) -> str:
        """Method and path only: never the query, body or the identity's credentials."""
        return f"{request.method.upper()} {request.path}"

    @classmethod
    async def _note(
        cls,
        progress: ProgressReporter,
        executor: ReplayExecutor,
        request: ReplayRequest,
        record: ReplayRecord | None,
        problems: int,
    ) -> int:
        """Warn about a refused or failed request (the first few one by one) and return the new count."""
        if record is None:
            # The executor lists each refusal as "<method> <path> as <identity>: <reason>".
            prefix = f"{request.method} {request.path} as {request.identity}: "
            last = executor.refusals[-1] if executor.refusals else ""
            reason = last[len(prefix) :] if last.startswith(prefix) else "refused by policy"
            text = f"api: refused {cls._label(request)} as {request.identity}: {reason}"
        elif record.error:
            text = f"api: {cls._label(request)} as {request.identity} failed: {record.error}"
        else:
            return problems
        problems += 1
        if problems <= MAX_REQUEST_WARNINGS:
            await progress.warning(text, identity=request.identity)
        return problems

    @staticmethod
    async def _send(executor: ReplayExecutor, request: ReplayRequest) -> ReplayRecord | None:
        try:
            return await executor.execute(request)
        except ReplayRefused:
            return None  # the executor already listed the refusal

    def analyse(self, raw: RawObservation) -> DeterministicReport:
        try:
            obs = ApiObservation.model_validate(raw.data)
        except ValidationError as exc:
            raise ConfigError("api observation is malformed") from exc
        return ApiChecks(obs).report(raw.subject)

    def evidence_pack(
        self, report: DeterministicReport, raw: RawObservation, quarantine: Quarantine
    ) -> tuple[EvidencePack, list[DetFinding]]:
        from gva.tools.api.evidence import ApiEvidenceBuilder

        return ApiEvidenceBuilder(self.instructions()).build(report, raw, quarantine)

    def instructions(self) -> str:
        from gva.tools.api.evidence import ApiEvidenceBuilder

        return ApiEvidenceBuilder.INSTRUCTIONS

    def llm_tools(self, report: DeterministicReport, raw: RawObservation) -> list[AgentTool[Any]]:
        session = self.sessions.get(raw.subject)
        if session is None:
            return []
        # One broker per subject, so every provider shares one replay budget and recheck sees every replay.
        broker = self.brokers.get(raw.subject)
        if broker is None:
            broker = ReplayBroker(session, ApiObservation.model_validate(raw.data), self._transport, self._env)
            self.brokers[raw.subject] = broker
        return broker.tools()

    def recheck(self, claim: Claim, report: DeterministicReport, raw: RawObservation) -> VerificationStatus | None:
        broker = self.brokers.get(raw.subject)
        return broker.recheck(claim) if broker is not None else None
