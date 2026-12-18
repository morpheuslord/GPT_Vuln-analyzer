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
        if inputs.spec_path:
            obs.spec = self._load_spec(inputs.spec_path)
        if inputs.har_path:
            obs.traffic = TrafficReader().read(inputs.har_path)
        if self._needs_contact(inputs):
            await self._probe(inputs, ctx, obs)
        else:
            obs.skipped.append("no identities, spec URL or GraphQL path: spec lint and traffic only, nothing sent")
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
                obs.spec = await self._fetch_spec(inputs, executor, obs)
                executor.policy.spec = obs.spec
            await self._run_plans(inputs, executor, obs)
        finally:
            obs.records, obs.refusals = executor.records, executor.refusals
            await executor.aclose()
        self.sessions[obs.base_url] = ReplaySession(guard, ctx.resolve, inputs, obs.spec, limiter, executor.policy)

    async def _fetch_spec(self, inputs: ApiInputs, executor: ReplayExecutor, obs: ApiObservation) -> ApiSpec | None:
        """Fetch the spec through the executor, so it gets the same scope, rate and size limits as any probe.

        The executor sends ``base_url + path``, so the spec URL must sit under ``base_url``; its remainder is the path.
        """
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
        try:
            record = await executor.execute(request)
            if not record.ok:
                raise ConfigError(f"spec_url answered {record.status or record.error}")
            return SpecParser().parse_text(executor.last_text, "spec_url")
        except (ReplayRefused, ConfigError) as exc:
            obs.skipped.append(f"could not load spec_url: {exc}")
            return obs.spec

    async def _run_plans(self, inputs: ApiInputs, executor: ReplayExecutor, obs: ApiObservation) -> None:
        planner = ProbePlanner(obs.spec or ApiSpec(), DependencyGraph(obs.spec or ApiSpec()), inputs)
        plans = []
        if obs.spec is not None:
            plans += [planner.plan_read_probes(), planner.plan_hierarchy(), planner.plan_version_diff()]
            plans += [planner.plan_mass_assignment(), planner.plan_lifecycle()]
        if inputs.graphql_path:
            plans.append(planner.plan_graphql())
        for requests, skips in plans:
            obs.skipped.extend(s for s in skips if s not in obs.skipped)
            for request in requests:
                record = await self._send(executor, request)
                if record is not None and request.purpose == "create":
                    for follow in planner.follow_up(record):
                        await self._send(executor, follow)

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
