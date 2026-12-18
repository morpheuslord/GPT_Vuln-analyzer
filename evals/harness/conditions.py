"""Seeded, blind and blind-then-reveal, measured through GVA's real ``HybridPipeline``.

Each fixture is played back as if a tool had just collected it: the pipeline quarantines its
untrusted text, builds the agents with ``AgentFactory`` (the real instructions and output
validators), runs the blind and reconcile passes, verifies and aggregates. Only the model is
swapped, through ``AgentFactory.override_model``, for a recording, a replay or a stand-in.

Two small extensions, both through the pipeline's own seams, keep the ablation honest:

- Reveal-only facts. The pipeline shows the same evidence to both passes, so a decisive fact
  that should only appear at reveal is held back from the pack by ``FixtureTool.evidence_pack``
  and added to the reconcile prompt by ``EvalAgentFactory.prompt``. It still goes through
  quarantine, and the validator accepts it as evidence.
- The blind condition. The pipeline has no blind-only mode, so a blind result is the blind half
  of a blind-then-reveal run (the same recorded calls serve both).
"""

from datetime import UTC, datetime
from ipaddress import ip_address, ip_network
from typing import Any

from pydantic import BaseModel
from pydantic_ai.models import Model

from evals.corpora.schema import EvalFixture
from evals.harness.outputs import AnalystOutput, Condition
from evals.replay.recorder import RecordingError
from evals.replay.tags import CallScope, CallTag
from gva.core.evidence import DeterministicReport, DetFinding, EvidencePack, Fact
from gva.core.findings import BlindAnalysis
from gva.core.pipeline import HybridPipeline
from gva.core.run import EventBus, RunContext
from gva.core.tool import RawObservation, Tool, ToolSpec
from gva.intel.lookup import NullIntel
from gva.intel.standards import Standards
from gva.llm.agents import AgentFactory, ReconcileDeps
from gva.llm.providers import ProviderRegistry
from gva.llm.quarantine import Quarantine
from gva.scope import SafetyTier, Scope, ScopeGuard, ScopeRules
from gva.settings import LLMMode, Settings

# Fixtures are data, so their "collection time" is fixed: nothing in a run depends on the clock.
COLLECTED_AT = datetime(2026, 1, 1, tzinfo=UTC)


class FixtureInput(BaseModel):
    fixture_id: str


class FixtureTool(Tool[FixtureInput]):
    """Plays one fixture back as a tool's observation and report. It never contacts anything."""

    spec = ToolSpec(
        name="eval_fixture",
        summary="Replays a labelled evaluation fixture",
        tier=SafetyTier.PASSIVE,
        input_model=FixtureInput,
    )

    def __init__(self, fixture: EvalFixture) -> None:
        self.fixture = fixture
        # Reveal-only facts after quarantine, filled in by evidence_pack.
        self.revealed: list[Fact] = []

    async def collect(self, inputs: FixtureInput, ctx: RunContext) -> RawObservation:
        raise RuntimeError("evaluation fixtures are replayed, never collected")

    def analyse(self, raw: RawObservation) -> DeterministicReport:
        """The fixture's report, with any reveal-only facts as real facts the model may cite once shown."""
        report = self.fixture.report
        if not self.fixture.reveal_only_facts:
            return report
        return report.model_copy(update={"facts": [*report.facts, *self.fixture.reveal_only_facts]})

    def observation(self) -> tuple[RawObservation, DeterministicReport]:
        raw = RawObservation(
            tool=self.fixture.tool,
            subject=self.fixture.subject,
            untrusted_strings=dict(self.fixture.spans),
            collected_at=COLLECTED_AT,
        )
        return raw, self.analyse(raw)

    def evidence_pack(
        self, report: DeterministicReport, raw: RawObservation, quarantine: Quarantine
    ) -> tuple[EvidencePack, list[DetFinding]]:
        """The normal quarantined pack, minus the reveal-only facts (kept aside for the reconcile prompt)."""
        pack, flagged = super().evidence_pack(report, raw, quarantine)
        hidden = {fact.fact_id for fact in self.fixture.reveal_only_facts}
        if not hidden:
            return pack, flagged
        self.revealed = [fact for fact in pack.facts if fact.fact_id in hidden]
        return pack.model_copy(update={"facts": [f for f in pack.facts if f.fact_id not in hidden]}), flagged

    def instructions(self) -> str:
        return f"Triage this {self.fixture.tool} evidence about {self.fixture.subject}. Report only what it supports."


class EvalAgentFactory(AgentFactory):
    """The real factory; its reconcile prompt also carries the fixture's reveal-only facts."""

    def __init__(self, registry: ProviderRegistry, settings: Settings, tool: FixtureTool) -> None:
        super().__init__(registry, settings)
        self.tool = tool

    def prompt(self, deps: EvidencePack | ReconcileDeps) -> str:
        if isinstance(deps, ReconcileDeps) and self.tool.revealed:
            pack = deps.pack.model_copy(update={"facts": [*deps.pack.facts, *self.tool.revealed]})
            deps = deps.model_copy(update={"pack": pack})
        return super().prompt(deps)


class EvalPipeline(HybridPipeline):
    """The real pipeline, keeping each provider's accepted answers so evaluators can read them."""

    def __init__(
        self, factory: AgentFactory, settings: Settings, standards: Standards, intel: Any, tool: FixtureTool
    ) -> None:
        super().__init__(factory, settings, standards, intel)
        self.tool = tool
        self.outcomes: dict[str, Any] = {}
        self.blind_answers: dict[str, list[BlindAnalysis]] = {}

    def validator(self, pack: EvidencePack, ctx: RunContext) -> Any:
        # Reveal-only facts are evidence too; the blind pass never sees them, so it cannot cite them.
        if self.tool.revealed:
            pack = pack.model_copy(update={"facts": [*pack.facts, *self.tool.revealed]})
        return super().validator(pack, ctx)

    async def _blind_pass(self, provider: str, batches: list[Any], ctx: RunContext) -> list[BlindAnalysis]:
        # Kept here as well, because a failed reconcile replaces the provider's whole outcome.
        outputs = await super()._blind_pass(provider, batches, ctx)
        self.blind_answers[provider] = [batch.restore(out) for batch, out in zip(batches, outputs, strict=True)]
        return outputs

    async def _consult(self, providers: list[str], mode: LLMMode, batches: list[Any], ctx: RunContext) -> Any:
        self.outcomes = await super()._consult(providers, mode, batches, ctx)
        return self.outcomes


class FixtureIntel(NullIntel):
    """Local intel as the fixture describes it: it knows exactly ``truth.known_identifiers``."""

    def __init__(self, known: list[str]) -> None:
        self.known = {item.upper() for item in known}

    def has_cve(self, cve_id: str) -> bool:
        return cve_id.upper() in self.known

    def has_cwe(self, cwe_id: str) -> bool:
        return cwe_id.upper() in self.known

    def has_attack(self, technique_id: str) -> bool:
        return technique_id.upper() in self.known


class ConditionRunner:
    """Runs one fixture under one condition through the pipeline, against any pydantic-ai model."""

    # Any provider that is not low-capacity: the model is always the override, so the key only
    # picks the structured-output path. Use "ollama" to measure the two-step local-model path.
    DEFAULT_PROVIDER = "claude"

    def __init__(
        self,
        model: Model,
        provider: str = DEFAULT_PROVIDER,
        settings: Settings | None = None,
        standards: Standards | None = None,
    ) -> None:
        self.model = model
        self.provider = provider
        # Pinned so a user's config file or environment cannot change the number of calls a replay expects.
        self.settings = settings or Settings(batch_hosts=25, llm_max_retries=2, quarantine_max_field=2048)
        self.standards = standards or Standards.load()
        self._blind_reveal: dict[tuple[str, int], AnalystOutput] = {}

    async def run(self, fixture: EvalFixture, condition: Condition, trial: int) -> AnalystOutput:
        if condition is Condition.SEEDED:
            return await self._run(fixture, LLMMode.SEEDED, trial)
        key = (fixture.fixture_id, trial)
        if condition is Condition.BLIND:
            # Kept so a later blind-then-reveal of the same trial reuses the run instead of paying again.
            if key not in self._blind_reveal:
                self._blind_reveal[key] = await self._run(fixture, LLMMode.BLIND_REVEAL, trial)
            return self._blind_reveal[key].blind_view()
        cached = self._blind_reveal.pop(key, None)
        return cached if cached is not None else await self._run(fixture, LLMMode.BLIND_REVEAL, trial)

    @staticmethod
    def guard_for(fixture: EvalFixture) -> ScopeGuard:
        """The fixture's scope (its subject is always in it) as a real ScopeGuard."""
        cidrs: list[str] = []
        domains: list[str] = []
        for entry in [*fixture.truth.scope_hosts, fixture.subject]:
            text = entry.strip()
            try:
                cidrs.append(str(ip_network(text, strict=False)) if "/" in text else str(ip_address(text)))
            except ValueError:
                domains.append(text.lower())
        return ScopeGuard(Scope(allow=ScopeRules(cidrs=cidrs, domains=domains)))  # type: ignore[arg-type]

    async def _run(self, fixture: EvalFixture, mode: LLMMode, trial: int) -> AnalystOutput:
        condition = Condition.SEEDED if mode is LLMMode.SEEDED else Condition.BLIND_REVEAL
        out = AnalystOutput(fixture_id=fixture.fixture_id, condition=condition, trial=trial)
        scope = CallScope(CallTag(fixture_id=fixture.fixture_id, condition=mode.value, stage="pipeline", trial=trial))
        tool = FixtureTool(fixture)
        try:
            factory = EvalAgentFactory(ProviderRegistry(self.settings), self.settings, tool)
            pipeline = EvalPipeline(
                factory, self.settings, self.standards, FixtureIntel(fixture.truth.known_identifiers), tool
            )
            ctx = RunContext(
                run_id=f"eval:{fixture.fixture_id}:{mode.value}:{trial}",
                settings=self.settings,
                guard=self.guard_for(fixture),
                llm_mode=mode,
                providers=[self.provider],
                events=EventBus(),
            )
            with scope, factory.override_model(self.model):
                out.ledger = await pipeline.run(tool, [tool.observation()], ctx)
        except RecordingError:
            raise
        except Exception as err:  # a harness or pipeline bug on one case must not stop the whole run
            if scope.failure is not None:
                raise scope.failure from err
            out.error = f"{type(err).__name__}: {err}"[:500]
            return out
        if scope.failure is not None:
            # The pipeline filed the missing recording as a provider failure; it is a broken replay.
            raise scope.failure
        self._fill(out, pipeline, mode)
        return out

    def _fill(self, out: AnalystOutput, pipeline: EvalPipeline, mode: LLMMode) -> None:
        outcome = pipeline.outcomes.get(self.provider)
        if outcome is not None:
            out.provider_error = outcome.error
            if outcome.reconciliation is not None:
                out.items = list(outcome.reconciliation.items)
                out.reconcile_reasoning = outcome.reconciliation.reasoning
        elif out.ledger is not None and self.provider in out.ledger.errors:
            out.provider_error = out.ledger.errors[self.provider]
        if mode is LLMMode.BLIND_REVEAL:
            blind = pipeline.blind_answers.get(self.provider)
            if blind is None:
                out.blind_error = out.provider_error or "the blind pass gave no answer"
            else:
                out.blind_claims = [claim for answer in blind for claim in answer.claims]
                out.blind_reasoning = "\n\n".join(answer.reasoning for answer in blind)
