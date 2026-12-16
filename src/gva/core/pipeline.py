"""The hybrid pipeline every tool inherits: stages Q, B, R, V, A and O after the tool's own D.

Q quarantines evidence; B asks each provider for claims blind (facts and spans, no verdicts);
R reveals the deterministic findings and asks for a stance on each; V re-checks every claim
the model added; A anonymises, shuffles and clusters the providers' answers into one ledger;
O is the ``Ledger`` itself. The model may add and may flag, but never deletes or lowers a
deterministic finding.

Owned by Foundation Task 9.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, TypeVar

from pydantic import BaseModel

from gva.core.evidence import EvidencePack
from gva.core.findings import BlindAnalysis, Reconciliation, Stance, VerificationStatus
from gva.errors import IntelUnavailable
from gva.llm.agents import ReconcileDeps
from gva.llm.aggregate import Aggregator, ProviderOutcome
from gva.llm.quarantine import Normaliser, Pseudonymiser, Quarantine
from gva.llm.validators import ClaimValidator
from gva.settings import LLMMode

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Sequence

    from gva.core.evidence import DeterministicReport, DetFinding
    from gva.core.findings import Claim, Ledger
    from gva.core.run import EventKind, RunContext
    from gva.core.tool import RawObservation, Tool
    from gva.intel.lookup import IntelLookup
    from gva.intel.standards import Standards
    from gva.llm.agents import AgentFactory
    from gva.settings import Settings

log = logging.getLogger(__name__)

M = TypeVar("M", bound=BaseModel)

# One JSON string literal. Used to swap batch aliases back to the original IDs, whole strings only.
_JSON_STRING = re.compile(r'"(?:[^"\\]|\\.)*"')


@dataclass(frozen=True)
class _Evidence:
    """One observation after stage Q: what the tool saw, its report (now with injection findings) and its pack."""

    raw: RawObservation
    report: DeterministicReport
    pack: EvidencePack


@dataclass(frozen=True)
class _Batch:
    """What one model call covers: a pack for at most ``batch_hosts`` subjects plus their findings.

    Tools reuse fact IDs across subjects (every host has a ``banner``), so when several
    observations share a batch their fact and span IDs get a prefix (``o2:banner``) and
    ``aliases`` maps each prefixed ID back to the original.
    """

    pack: EvidencePack
    findings: list[DetFinding]
    aliases: dict[str, str] = field(default_factory=dict)

    @classmethod
    def of(cls, tool: str, members: list[_Evidence]) -> _Batch:
        """Merge the members' packs and findings into one batch."""
        if len(members) == 1:
            return cls(members[0].pack, list(members[0].report.findings))
        pack = EvidencePack(
            tool=tool,
            subject=", ".join(dict.fromkeys(member.pack.subject for member in members)),
            facts=[],
            spans={},
            pseudonyms={},
            instructions=members[0].pack.instructions,
        )
        findings: list[DetFinding] = []
        aliases: dict[str, str] = {}
        for number, member in enumerate(members, 1):
            prefix = f"o{number}:"
            pack.facts.extend(fact.model_copy(update={"fact_id": prefix + fact.fact_id}) for fact in member.pack.facts)
            pack.spans.update({prefix + key: text for key, text in member.pack.spans.items()})
            pack.pseudonyms.update(member.pack.pseudonyms)
            findings.extend(
                det.model_copy(update={"fact_refs": [prefix + ref for ref in det.fact_refs]})
                for det in member.report.findings
            )
            ids = [fact.fact_id for fact in member.pack.facts] + list(member.pack.spans)
            ids += [ref for det in member.report.findings for ref in det.fact_refs]
            aliases.update({prefix + original: original for original in ids})
        return cls(pack, findings, aliases)

    def restore(self, model: M) -> M:
        """Put real IDs and values back into a model's answer: undo the aliases, then the pseudonyms."""
        text = model.model_dump_json()
        if self.aliases:
            text = _JSON_STRING.sub(self._unalias, text)
        for placeholder, original in self.pack.pseudonyms.items():
            # json.dumps escapes the original so it stays a valid JSON string body.
            text = text.replace(placeholder, json.dumps(original)[1:-1])
        return type(model).model_validate_json(text)

    def _unalias(self, match: re.Match[str]) -> str:
        original = self.aliases.get(json.loads(match.group(0)))
        return match.group(0) if original is None else json.dumps(original)


class HybridPipeline:
    """Runs the LLM stages over one step's observations and returns the ledger.

    Behaviour pinned by Task 9's tests:

    - Stage Q runs ``tool.evidence_pack`` per observation; its injection findings join the
      deterministic findings.
    - ``off``: every deterministic finding becomes ``DET_ONLY``; no model is called.
    - ``seeded``: one reconcile call per provider with ``ReconcileDeps(blind=None)``.
    - ``blind-reveal``: a blind call per provider that never contains deterministic finding
      text, then a reconcile call with the blind result.
    - Packs are chunked so one call covers at most ``settings.batch_hosts`` subjects; claims
      stay per subject.
    - Providers run concurrently; a provider that fails is recorded in ``Ledger.errors`` and
      the run carries on.
    - Every ``stage``, ``provider_done``, ``finding`` and ``error`` event goes to ``ctx.events``.

    ``quarantine`` and ``validator`` build the per-run collaborators; subclasses may override
    them (tests swap in fakes this way).
    """

    BLIND_PROMPT = (
        "Below is the evidence pack for this step as JSON. Report the security issues you see, "
        "one claim per subject, citing fact and span IDs as evidence_refs.\n"
    )
    RECONCILE_PROMPT = (
        "Below, as JSON, are the evidence pack, your own earlier claims (null if there were none) "
        "and the deterministic findings. Take a stance on each finding (AGREE, DISPUTE citing the "
        "facts that contradict it, or REFINE) and ADD anything they missed.\n"
    )
    # Long provider errors are cut to this many characters in the ledger.
    MAX_ERROR = 500

    def __init__(
        self,
        factory: AgentFactory,
        settings: Settings,
        standards: Standards,
        intel: IntelLookup,
    ) -> None:
        self.factory = factory
        self.settings = settings
        self.standards = standards
        self.intel = intel

    def quarantine(self) -> Quarantine:
        """A fresh quarantine for one run, so a value keeps the same placeholder in all of the run's packs."""
        return Quarantine(Normaliser(self.settings.quarantine_max_field), Pseudonymiser())

    def validator(self, pack: EvidencePack, ctx: RunContext) -> ClaimValidator:
        """The output validator for calls about ``pack``."""
        return ClaimValidator(pack, ctx.guard, self.standards, self.intel)

    async def run(
        self,
        tool: Tool[Any],
        observations: list[tuple[RawObservation, DeterministicReport]],
        ctx: RunContext,
    ) -> Ledger:
        """Run stages Q to O over the observations and return one ledger for them."""
        await self._publish(ctx, "stage", "quarantine")
        quarantine = self.quarantine()
        evidence: list[_Evidence] = []
        for raw, report in observations:
            pack, flagged = tool.evidence_pack(report, raw, quarantine)
            if flagged:
                report = report.model_copy(update={"findings": [*report.findings, *flagged]})
            evidence.append(_Evidence(raw, report, pack))

        mode = ctx.llm_mode if tool.spec.llm_enabled else LLMMode.OFF
        providers = list(dict.fromkeys(ctx.providers))
        outcomes: dict[str, ProviderOutcome] = {}
        verification: dict[str, VerificationStatus] = {}
        if mode is not LLMMode.OFF and providers and evidence:
            outcomes = await self._consult(providers, mode, self._batches(tool.spec.name, evidence), ctx)
            await self._publish(ctx, "stage", "verify")
            verification = self._verify(tool, evidence, outcomes)

        await self._publish(ctx, "stage", "aggregate")
        reports = [item.report for item in evidence]
        ledger = Aggregator(ctx.run_id).aggregate(tool.spec.name, reports, outcomes, verification)
        for finding in ledger.findings:
            await self._publish(
                ctx,
                "finding",
                finding.title,
                fingerprint=finding.fingerprint,
                state=str(finding.state),
                severity=finding.severity.name,
            )
        return ledger

    def _batches(self, tool: str, evidence: list[_Evidence]) -> list[_Batch]:
        """Group observations by subject and cut them into batches of ``batch_hosts`` subjects."""
        groups: dict[str, list[_Evidence]] = {}
        for item in evidence:
            groups.setdefault(item.report.subject.casefold(), []).append(item)
        subjects = list(groups.values())
        size = self.settings.batch_hosts
        return [
            _Batch.of(tool, [member for group in subjects[start : start + size] for member in group])
            for start in range(0, len(subjects), size)
        ]

    async def _consult(
        self, providers: list[str], mode: LLMMode, batches: list[_Batch], ctx: RunContext
    ) -> dict[str, ProviderOutcome]:
        """Stages B and R: every provider at once, the blind pass finishing before the reveal."""
        outcomes: dict[str, ProviderOutcome] = {}
        blinds: dict[str, Sequence[BlindAnalysis | None]] = {p: [None] * len(batches) for p in providers}
        if mode is LLMMode.BLIND_REVEAL:
            await self._publish(ctx, "stage", "blind")
            answers = await self._each_provider(providers, lambda p: self._blind_pass(p, batches, ctx))
            survivors = await self._settle(answers, outcomes, ctx)
            blinds = {provider: survivors[provider] for provider in survivors}

        await self._publish(ctx, "stage", "reconcile")
        live = list(blinds)
        replies = await self._each_provider(live, lambda p: self._reconcile_pass(p, batches, blinds[p], ctx))
        for provider, reconciled in (await self._settle(replies, outcomes, ctx)).items():
            restored = [
                batch.restore(blind)
                for batch, blind in zip(batches, blinds[provider], strict=True)
                if blind is not None
            ]
            answered = [batch.restore(reply) for batch, reply in zip(batches, reconciled, strict=True)]
            outcomes[provider] = ProviderOutcome(
                provider=provider,
                blind=BlindAnalysis(
                    reasoning="\n\n".join(b.reasoning for b in restored),
                    claims=[claim for b in restored for claim in b.claims],
                )
                if restored
                else None,
                reconciliation=Reconciliation(
                    reasoning="\n\n".join(r.reasoning for r in answered),
                    items=[item for r in answered for item in r.items],
                ),
            )
            await self._publish(ctx, "provider_done", f"{provider} answered", provider=provider, ok=True)
        return outcomes

    async def _blind_pass(self, provider: str, batches: list[_Batch], ctx: RunContext) -> list[BlindAnalysis]:
        """Stage B for one provider: facts and quarantined spans only, never a verdict."""
        outputs = []
        for batch in batches:
            agent = self.factory.blind(provider, self.validator(batch.pack, ctx))
            result = await agent.run(self.BLIND_PROMPT + batch.pack.model_dump_json(), deps=batch.pack)
            outputs.append(result.output)
        return outputs

    async def _reconcile_pass(
        self, provider: str, batches: list[_Batch], blinds: Sequence[BlindAnalysis | None], ctx: RunContext
    ) -> list[Reconciliation]:
        """Stage R for one provider: its own blind claims (if any) next to the deterministic findings."""
        outputs = []
        for batch, blind in zip(batches, blinds, strict=True):
            deps = ReconcileDeps(pack=batch.pack, blind=blind, det_findings=batch.findings)
            agent = self.factory.reconcile(provider, self.validator(batch.pack, ctx))
            result = await agent.run(self.RECONCILE_PROMPT + deps.model_dump_json(), deps=deps)
            outputs.append(result.output)
        return outputs

    @staticmethod
    async def _each_provider(
        providers: list[str], ask: Callable[[str], Awaitable[list[M]]]
    ) -> dict[str, list[M] | Exception]:
        """Run ``ask`` for every provider concurrently. A failure is returned, never raised,
        so one bad key or one timeout cannot cancel the other providers."""

        async def guarded(provider: str) -> list[M] | Exception:
            try:
                return await ask(provider)
            except Exception as exc:  # any provider failure: HTTP error, timeout, retries exhausted
                log.warning("provider %s failed", provider, exc_info=True)
                return exc

        async with asyncio.TaskGroup() as group:
            tasks = {provider: group.create_task(guarded(provider)) for provider in providers}
        return {provider: task.result() for provider, task in tasks.items()}

    async def _settle(
        self, answers: dict[str, list[M] | Exception], outcomes: dict[str, ProviderOutcome], ctx: RunContext
    ) -> dict[str, list[M]]:
        """Record failed providers in ``outcomes`` and return the answers of the rest."""
        live: dict[str, list[M]] = {}
        for provider, answer in answers.items():
            if isinstance(answer, Exception):
                error = f"{type(answer).__name__}: {answer}"[: self.MAX_ERROR]
                outcomes[provider] = ProviderOutcome(provider=provider, error=error)
                await self._publish(ctx, "error", error, provider=provider)
                await self._publish(ctx, "provider_done", f"{provider} failed", provider=provider, ok=False)
            else:
                live[provider] = answer
        return live

    def _verify(
        self, tool: Tool[Any], evidence: list[_Evidence], outcomes: dict[str, ProviderOutcome]
    ) -> dict[str, VerificationStatus]:
        """Stage V: a verdict for every claim a model added or used to refine a finding."""
        verdicts: dict[str, VerificationStatus] = {}
        for provider, outcome in outcomes.items():
            if outcome.reconciliation is None:
                continue
            for index, item in enumerate(outcome.reconciliation.items):
                if item.claim is not None and item.stance in (Stance.ADD, Stance.REFINE):
                    verdicts[Aggregator.claim_key(provider, index)] = self._check(tool, item.claim, evidence)
        return verdicts

    def _check(self, tool: Tool[Any], claim: Claim, evidence: list[_Evidence]) -> VerificationStatus:
        """Verify one claim: its premises, then the tool's own re-check, then its identifiers."""
        if not claim.evidence_refs:
            return VerificationStatus.UNVERIFIABLE  # a claim that cites nothing cannot be checked
        same = [item for item in evidence if item.report.subject.casefold() == claim.subject.casefold()]
        known = {fact.fact_id for item in same for fact in item.report.facts} | {
            span for item in same for span in item.pack.spans
        }
        if not set(claim.evidence_refs) <= known:
            return VerificationStatus.REFUTED  # it rests on evidence this subject does not have

        for item in same:
            try:
                status = tool.recheck(claim, item.report, item.raw)
            except Exception:  # a broken re-check means "cannot check", never a failed run
                log.warning("recheck in %s failed", tool.spec.name, exc_info=True)
                status = None
            if status is not None:
                return status

        # Intel only proves an identifier exists, not that it applies here, so the best an
        # identifier check can give is UNVERIFIABLE; an identifier nobody knows is REFUTED.
        seen = " ".join(item.pack.model_dump_json() for item in same).upper()
        lookups: dict[str, Callable[[str], bool]] = {
            "cve": self.intel.has_cve,
            "cwe": self.intel.has_cwe,
            "attack": self.intel.has_attack,
        }
        try:
            for kind, value in Aggregator.identifiers(claim):
                if value.upper() not in seen and not (kind in lookups and lookups[kind](value)):
                    return VerificationStatus.REFUTED
        except IntelUnavailable:
            return VerificationStatus.UNVERIFIABLE
        return VerificationStatus.UNVERIFIABLE

    @staticmethod
    async def _publish(
        ctx: RunContext, kind: EventKind, message: str, provider: str | None = None, **data: Any
    ) -> None:
        # Imported here: gva.core.run builds this pipeline, so a module-level import would be circular.
        from gva.core.run import RunEvent

        await ctx.events.publish(
            RunEvent(run_id=ctx.run_id, kind=kind, provider=provider, message=message, data=data)
        )
