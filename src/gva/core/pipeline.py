"""The hybrid pipeline every tool inherits: stages Q, B, R, V, A and O after the tool's own D.

Q quarantines evidence; B asks each provider for claims blind (facts and spans, no verdicts);
R reveals the deterministic findings and asks for a stance on each; V re-checks every claim
the model added; A anonymises, shuffles and clusters the providers' answers into one ledger;
O is the ``Ledger`` itself. The model may add and may flag, but never deletes or lowers a
deterministic finding.

Agents get no tools in 3.0.0 (capability denial): ``Tool.llm_tools`` is kept for later
releases and is not wired in here, so a model reading target data can only answer.

Owned by Foundation Task 9.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, ClassVar, TypeVar, cast

import httpx
from pydantic import BaseModel, SecretStr
from pydantic_ai import ModelRetry

from gva.core.evidence import EvidencePack
from gva.core.findings import BlindAnalysis, Reconciliation, Stance, VerificationStatus
from gva.errors import RECOVERABLE_ERRORS, GVAError
from gva.llm.agents import ReconcileDeps
from gva.llm.aggregate import Aggregator, ProviderOutcome
from gva.llm.quarantine import Normaliser, Pseudonymiser, Quarantine
from gva.llm.validators import ClaimValidator
from gva.settings import LLMMode

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Iterator, Sequence

    from gva.core.evidence import DeterministicReport, DetFinding
    from gva.core.findings import Claim, Finding, Ledger, ReconcileItem
    from gva.core.progress import ProgressReporter, ProgressTask
    from gva.core.run import EventKind, RunContext
    from gva.core.tool import RawObservation, Tool
    from gva.intel.lookup import IntelLookup
    from gva.intel.standards import Standards
    from gva.llm.agents import AgentFactory
    from gva.settings import Settings

log = logging.getLogger(__name__)

M = TypeVar("M", bound=BaseModel)

# Everything a model call can end in: our own errors, HTTP and socket failures (timeouts
# included), answers that fail validation, the SDK's run errors (a RuntimeError) and the
# ordinary bugs of third-party provider code. One provider failing must not sink the others.
PROVIDER_FAILURES: tuple[type[Exception], ...] = (*RECOVERABLE_ERRORS, httpx.HTTPError)


@dataclass(frozen=True)
class _Evidence:
    """One observation after stage Q: what the tool saw, its report (now with injection
    findings) and its pack. ``pack`` is None when building it failed; that observation then
    keeps its deterministic findings but is never shown to a model."""

    raw: RawObservation
    report: DeterministicReport
    pack: EvidencePack | None


@dataclass(frozen=True)
class _Subject:
    """What stage V knows about one subject: every evidence ID it has and every identifier in it."""

    items: list[_Evidence]
    refs: frozenset[str]
    identifiers: frozenset[tuple[str, str]]


@dataclass(frozen=True)
class _Batch:
    """What one model call covers: a pack for at most ``batch_hosts`` subjects plus their findings.

    Tools reuse fact IDs across subjects (every host has a ``banner``), so when several
    observations share a batch their fact and span IDs get a prefix (``o2:banner``).
    ``aliases`` maps each prefixed ID back to the original and ``owners`` to the subjects of
    the observation it belongs to (``Aggregator.subjects_of``: the report's subject and the
    narrower ones its facts name), so an answer can only ever cite a subject's own evidence.
    """

    pack: EvidencePack
    findings: list[DetFinding]
    aliases: dict[str, str] = field(default_factory=dict)
    owners: dict[str, frozenset[str]] = field(default_factory=dict)
    subjects: tuple[str, ...] = ()

    # How many subject names a progress line shows before it says "+N more".
    SHOWN_SUBJECTS: ClassVar[int] = 3

    @classmethod
    def of(cls, tool: str, members: list[tuple[_Evidence, EvidencePack]]) -> _Batch:
        """Merge the members' packs and findings into one batch."""
        subjects = tuple(dict.fromkeys(item.report.subject for item, _ in members))
        if len(members) == 1:
            item, only = members[0]
            return cls(only, list(item.report.findings), subjects=subjects)
        pack = EvidencePack(
            tool=tool,
            subject=", ".join(dict.fromkeys(member.subject for _, member in members)),
            facts=[],
            spans={},
            pseudonyms={},
            instructions=members[0][1].instructions,
        )
        findings: list[DetFinding] = []
        aliases: dict[str, str] = {}
        owners: dict[str, frozenset[str]] = {}
        for number, (item, member) in enumerate(members, 1):
            prefix = f"o{number}:"
            pack.facts.extend(fact.model_copy(update={"fact_id": prefix + fact.fact_id}) for fact in member.facts)
            pack.spans.update({prefix + key: text for key, text in member.spans.items()})
            pack.pseudonyms.update(member.pseudonyms)
            findings.extend(
                det.model_copy(update={"fact_refs": [prefix + ref for ref in det.fact_refs]})
                for det in item.report.findings
            )
            ids = [fact.fact_id for fact in member.facts] + list(member.spans)
            ids += [ref for det in item.report.findings for ref in det.fact_refs]
            aliases.update({prefix + original: original for original in ids})
            names = Aggregator.subjects_of(item.report)
            owners.update({prefix + original: names for original in ids})
        return cls(pack, findings, aliases, owners, subjects)

    def summary(self) -> str:
        """The subjects this batch covers, for progress lines: names only, never evidence."""
        shown = ", ".join(subject[:60] for subject in self.subjects[: self.SHOWN_SUBJECTS])
        extra = len(self.subjects) - self.SHOWN_SUBJECTS
        return f"{shown} (+{extra} more)" if extra > 0 else shown

    def restore(self, model: M) -> M:
        """Put real values and IDs back into a model's answer: the pseudonyms, then the aliases.

        An aliased ID is only turned back into the original when it belongs to the subject the
        claim or stance is about. Another subject's evidence stays aliased, so it matches no
        fact later and cannot support (or dispute) anything on this subject.
        """
        text = model.model_dump_json()
        for placeholder, original in self.pack.pseudonyms.items():
            # json.dumps escapes the original so it stays a valid JSON string body.
            text = text.replace(placeholder, json.dumps(original)[1:-1])
        restored = type(model).model_validate_json(text)
        if not self.aliases:
            return restored
        if isinstance(restored, BlindAnalysis):
            return restored.model_copy(update={"claims": [self._own_claim(claim) for claim in restored.claims]})
        if isinstance(restored, Reconciliation):
            return restored.model_copy(update={"items": [self._own_item(item) for item in restored.items]})
        return restored

    def _own_claim(self, claim: Claim) -> Claim:
        refs = [self._local(ref, claim.subject) for ref in claim.evidence_refs]
        return claim.model_copy(update={"evidence_refs": refs})

    def _own_item(self, item: ReconcileItem) -> ReconcileItem:
        subject = item.target_subject or (item.claim.subject if item.claim is not None else None)
        if subject is None:
            # No subject named: the rule's own subject, when the rule fired on exactly one here.
            ruled = {det.subject.casefold() for det in self.findings if det.rule_id == item.target_rule_id}
            subject = ruled.pop() if len(ruled) == 1 else None
        update: dict[str, Any] = {"cited_fact_ids": [self._local(ref, subject) for ref in item.cited_fact_ids]}
        if item.claim is not None:
            update["claim"] = self._own_claim(item.claim)
        return item.model_copy(update=update)

    def _local(self, ref: str, subject: str | None) -> str:
        """The original ID when ``ref`` is an alias of ``subject``'s evidence, else ``ref`` unchanged."""
        original = self.aliases.get(ref)
        if original is None or subject is None or subject.casefold() not in self.owners[ref]:
            return ref
        return original


class _RejectionCounter:
    """Stands in for a validator and counts the answers it sends back (``ModelRetry``).

    The model's retry loop runs inside the agent, so this is how the pipeline learns that a call
    needed retries and can say so. Everything else is the wrapped validator's own behaviour.
    """

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.rejected = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    # Explicit parameters: Pydantic AI reads a validator's signature to decide what to pass it.
    def validate_blind(self, out: BlindAnalysis) -> BlindAnalysis:
        result: BlindAnalysis = self._counted(self._inner.validate_blind, out)
        return result

    def validate_reconcile(
        self, out: Reconciliation, det_findings: Sequence[DetFinding] | None = None
    ) -> Reconciliation:
        result: Reconciliation = self._counted(self._inner.validate_reconcile, out, det_findings=det_findings)
        return result

    def _counted(self, check: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        try:
            return check(*args, **kwargs)
        except ModelRetry:
            self.rejected += 1
            raise


class HybridPipeline:
    """Runs the LLM stages over one step's observations and returns the ledger.

    Behaviour pinned by Task 9's tests:

    - Stage Q runs ``tool.evidence_pack`` per observation; its injection findings join the
      deterministic findings. A pack that fails to build keeps that observation away from
      the models and is recorded in ``Ledger.errors["quarantine"]``.
    - ``off``: every deterministic finding becomes ``DET_ONLY``; no model is called.
    - ``seeded``: one reconcile call per provider with ``ReconcileDeps(blind=None)``.
    - ``blind-reveal``: a blind call per provider that never contains deterministic finding
      text, then a reconcile call with the blind result.
    - Packs are chunked so one call covers at most ``settings.batch_hosts`` subjects; claims
      stay per subject.
    - Providers run concurrently; a provider that fails is recorded in ``Ledger.errors`` (with
      any credential scrubbed out of the message) and the run carries on.
    - Every ``stage``, ``provider_done``, ``finding`` and ``error`` event goes to ``ctx.events``.
      Stage events carry ``data["stage"]`` (``Q``, ``B``, ``R``, ``V``, ``A``, ``O``); ``B``
      and ``R`` are per provider. Finding events carry the serialised ``Finding`` in
      ``data["finding"]``.
    - Progress goes out as ``progress`` events next to those stages (they never replace them):
      ``batches`` (how many batches were built), ``<provider> batches`` per provider (N of M
      model calls, tagged with the provider, ``item`` naming the batch's subjects and never
      its evidence), ``verify claims`` (N of M) and ``findings`` (the ledger's count). An
      answer the validator sent back for fixes shows as a ``warning`` with the retry count.

    ``quarantine`` and ``validator`` build the per-run collaborators; subclasses may override
    them (tests swap in fakes this way). ``on_blind`` and ``on_outcomes`` are hooks that see
    each provider's restored blind answers and the final outcomes; they do nothing here and
    exist so a subclass (the evaluation harness, a logger) can watch a run without reaching
    into the private stages.
    """

    # Long provider errors are cut to this many characters in the ledger.
    MAX_ERROR = 500

    # Credential shapes that provider SDKs and HTTP clients can echo back in an error message,
    # with what each is replaced by: OpenAI/Anthropic keys, Google API keys, bearer and basic
    # tokens, and name=value or "name": "value" pairs for keys, tokens and passwords.
    SECRET_SHAPES: ClassVar[tuple[tuple[re.Pattern[str], str], ...]] = (
        (re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}"), "[redacted]"),
        (re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}"), "[redacted]"),
        (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{8,}"), r"\1 [redacted]"),
        (
            re.compile(
                r"(?i)\b(api[_-]?key|key|access[_-]?token|token|secret|password|authorization)"
                r"([\"']?\s*[:=]\s*[\"']?)(?!\[redacted\])[^\s&\"',;}]+"
            ),
            r"\1\2[redacted]",
        ),
    )
    # Control characters (newlines, escapes) are flattened so an error stays one plain line.
    _CONTROL: ClassVar[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f-\x9f]+")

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

    async def on_blind(self, provider: str, analyses: list[BlindAnalysis]) -> None:
        """Called once per provider after its blind pass, with real values and IDs put back."""

    async def on_outcomes(self, outcomes: dict[str, ProviderOutcome]) -> None:
        """Called once per run after every provider has answered or failed."""

    def redact(self, text: str) -> str:
        """``text`` with every configured secret and every credential-shaped string replaced.

        Used on provider error messages before they reach the ledger, events or logs:
        truncating alone would still leak a key that an SDK quoted near the start.
        """
        for secret in self._secret_values():
            text = text.replace(secret, "[redacted]")
        for pattern, replacement in self.SECRET_SHAPES:
            text = pattern.sub(replacement, text)
        return self._CONTROL.sub(" ", text).strip()

    async def run(
        self,
        tool: Tool[Any],
        observations: list[tuple[RawObservation, DeterministicReport]],
        ctx: RunContext,
    ) -> Ledger:
        """Run stages Q to O over the observations and return one ledger for them."""
        await self._publish(ctx, "stage", "quarantine", stage="Q")
        evidence, broken = self._quarantine(tool, observations)

        mode = LLMMode(ctx.llm_mode) if tool.spec.llm_enabled else LLMMode.OFF
        providers = list(dict.fromkeys(ctx.providers))
        outcomes: dict[str, ProviderOutcome] = {}
        verification: dict[str, VerificationStatus] = {}
        # Batches are only built when a model will read them: off-mode runs skip the merging.
        batches = self._batches(tool.spec.name, evidence) if mode is not LLMMode.OFF and providers else []
        if batches:
            subjects = sum(len(batch.subjects) for batch in batches)
            await ctx.progress.update(
                "batches",
                current=len(batches),
                total=len(batches),
                unit="batches",
                message=f"{len(batches)} batches built for {subjects} subjects",
                done=True,
            )
            outcomes = await self._consult(providers, mode, batches, ctx)
            await self._publish(ctx, "stage", "verify", stage="V")
            verification = await self._verify(tool, evidence, outcomes, ctx)

        await self._publish(ctx, "stage", "aggregate", stage="A")
        reports = [item.report for item in evidence]
        ledger = Aggregator(ctx.run_id).aggregate(tool.spec.name, reports, outcomes, verification)
        total = len(ledger.findings)
        await ctx.progress.update(
            "findings",
            current=total,
            total=total,
            unit="findings",
            message=f"{total} findings, {len(ledger.hypotheses)} hypotheses",
            done=True,
        )
        if broken:
            ledger.errors["quarantine"] = "; ".join(broken)[: self.MAX_ERROR]
            await self._publish(ctx, "error", ledger.errors["quarantine"])
        for finding in ledger.findings:
            await self._publish_finding(ctx, finding)
        await self._publish(ctx, "stage", "ledger ready", stage="O")
        return ledger

    def _quarantine(
        self, tool: Tool[Any], observations: list[tuple[RawObservation, DeterministicReport]]
    ) -> tuple[list[_Evidence], list[str]]:
        """Stage Q for every observation. A pack that fails to build never stops the deterministic result."""
        quarantine = self.quarantine()
        evidence: list[_Evidence] = []
        broken: list[str] = []
        for raw, report in observations:
            try:
                pack, flagged = tool.evidence_pack(report, raw, quarantine)
            except RECOVERABLE_ERRORS as exc:  # a tool bug here must not cost the user the deterministic findings
                log.warning("evidence pack for %s in %s failed", report.subject, tool.spec.name, exc_info=True)
                broken.append(f"{report.subject[:80]}: evidence pack failed ({type(exc).__name__}), not sent to models")
                evidence.append(_Evidence(raw, report, None))
                continue
            if flagged:
                report = report.model_copy(update={"findings": [*report.findings, *flagged]})
            evidence.append(_Evidence(raw, report, pack))
        return evidence, broken

    def _batches(self, tool: str, evidence: list[_Evidence]) -> list[_Batch]:
        """Group observations by subject and cut them into batches of ``batch_hosts`` subjects."""
        groups: dict[str, list[tuple[_Evidence, EvidencePack]]] = {}
        for item in evidence:
            if item.pack is not None:
                groups.setdefault(item.report.subject.casefold(), []).append((item, item.pack))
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
        # One counter per provider over every call it makes: blind and reconcile, one per batch each.
        passes = 2 if mode is LLMMode.BLIND_REVEAL else 1
        counters = {
            p: ctx.progress.child(provider=p).task(f"{p} batches", len(batches) * passes, "batches") for p in providers
        }
        for counter in counters.values():
            await counter.start()
        if mode is LLMMode.BLIND_REVEAL:
            answers = await self._each_provider(providers, lambda p: self._blind_pass(p, batches, ctx, counters[p]))
            survivors = await self._settle(answers, outcomes, ctx)
            blinds = {provider: survivors[provider] for provider in survivors}
            await self._close_failed(counters, outcomes)

        live = list(blinds)
        replies = await self._each_provider(
            live, lambda p: self._reconcile_pass(p, batches, blinds[p], ctx, counters[p])
        )
        for provider, reconciled in (await self._settle(replies, outcomes, ctx)).items():
            try:
                outcomes[provider] = self._outcome(provider, batches, blinds[provider], reconciled)
            except (GVAError, LookupError, ValueError, TypeError) as exc:  # an answer that cannot be mapped back
                await self._fail(provider, exc, outcomes, ctx)
                continue
            await self._publish(ctx, "provider_done", f"{provider} answered", provider=provider, ok=True)
        await self._close_failed(counters, outcomes)
        for counter in counters.values():
            await counter.done()
        await self.on_outcomes(outcomes)
        return outcomes

    @staticmethod
    async def _close_failed(counters: dict[str, ProgressTask], outcomes: dict[str, ProviderOutcome]) -> None:
        """Finish the batch counter of every provider that failed, so no display waits on it."""
        for provider, outcome in outcomes.items():
            if outcome.error is not None and provider in counters:
                await counters[provider].done("failed")

    @staticmethod
    def _outcome(
        provider: str,
        batches: list[_Batch],
        blinds: Sequence[BlindAnalysis | None],
        reconciled: list[Reconciliation],
    ) -> ProviderOutcome:
        """One provider's answers over all batches, with real values and IDs put back."""
        restored = [batch.restore(blind) for batch, blind in zip(batches, blinds, strict=True) if blind is not None]
        answered = [batch.restore(reply) for batch, reply in zip(batches, reconciled, strict=True)]
        return ProviderOutcome(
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

    async def _blind_pass(
        self, provider: str, batches: list[_Batch], ctx: RunContext, counter: ProgressTask | None = None
    ) -> list[BlindAnalysis]:
        """Stage B for one provider: facts and quarantined spans only, never a verdict."""
        await self._publish(ctx, "stage", "blind pass", provider=provider, stage="B")
        outputs = []
        for number, batch in enumerate(batches, 1):
            checker = _RejectionCounter(self.validator(batch.pack, ctx))
            agent = self.factory.blind(provider, cast("ClaimValidator", checker))
            result = await agent.run(self.factory.prompt(batch.pack), deps=batch.pack)
            outputs.append(result.output)
            await self._batch_done(ctx, provider, "blind", number, batches, checker, counter)
        # Kept for the hook here, because a failed reconcile later replaces the whole outcome.
        await self.on_blind(provider, [batch.restore(out) for batch, out in zip(batches, outputs, strict=True)])
        return outputs

    async def _reconcile_pass(
        self,
        provider: str,
        batches: list[_Batch],
        blinds: Sequence[BlindAnalysis | None],
        ctx: RunContext,
        counter: ProgressTask | None = None,
    ) -> list[Reconciliation]:
        """Stage R for one provider: its own blind claims (if any) next to the deterministic findings."""
        await self._publish(ctx, "stage", "reconcile", provider=provider, stage="R")
        outputs = []
        for number, (batch, blind) in enumerate(zip(batches, blinds, strict=True), 1):
            deps = ReconcileDeps(pack=batch.pack, blind=blind, det_findings=batch.findings)
            checker = _RejectionCounter(self.validator(batch.pack, ctx))
            agent = self.factory.reconcile(provider, cast("ClaimValidator", checker))
            result = await agent.run(self.factory.prompt(deps), deps=deps)
            outputs.append(result.output)
            await self._batch_done(ctx, provider, "reconcile", number, batches, checker, counter)
        return outputs

    @staticmethod
    async def _batch_done(
        ctx: RunContext,
        provider: str,
        stage: str,
        number: int,
        batches: list[_Batch],
        checker: _RejectionCounter,
        counter: ProgressTask | None,
    ) -> None:
        """Report one finished model call: the batch counter moves on, and any answers the
        validator sent back for fixes show as a warning with how many retries it took."""
        reporter: ProgressReporter = counter.reporter if counter is not None else ctx.progress.child(provider=provider)
        if checker.rejected:
            times = "time" if checker.rejected == 1 else "times"
            where = f"{stage} batch {number}/{len(batches)}"
            await reporter.warning(
                f"{provider}: {where} answer sent back {checker.rejected} {times} for fixes",
                llm_pass=stage,
                batch=number,
                retries=checker.rejected,
            )
        if counter is not None:
            await counter.advance(item=f"{stage} {number}/{len(batches)}: {batches[number - 1].summary()}")

    @staticmethod
    async def _each_provider(
        providers: list[str], ask: Callable[[str], Awaitable[list[M]]]
    ) -> dict[str, list[M] | Exception]:
        """Run ``ask`` for every provider concurrently. A failure is returned, never raised,
        so one bad key or one timeout cannot cancel the other providers."""

        async def guarded(provider: str) -> list[M] | Exception:
            try:
                return await ask(provider)
            except PROVIDER_FAILURES as exc:  # HTTP error, timeout, retries exhausted, unusable output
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
                await self._fail(provider, answer, outcomes, ctx)
            else:
                live[provider] = answer
        return live

    async def _fail(self, provider: str, exc: Exception, outcomes: dict[str, ProviderOutcome], ctx: RunContext) -> None:
        """Record one provider's failure, with credentials scrubbed out before it goes anywhere."""
        error = self.redact(f"{type(exc).__name__}: {exc}")[: self.MAX_ERROR]
        # No traceback in the log: an SDK exception's arguments can still hold the raw key.
        log.warning("provider %s failed: %s", provider, error)
        outcomes[provider] = ProviderOutcome(provider=provider, error=error)
        await self._publish(ctx, "error", error, provider=provider)
        await self._publish(ctx, "provider_done", f"{provider} failed", provider=provider, ok=False)

    async def _verify(
        self,
        tool: Tool[Any],
        evidence: list[_Evidence],
        outcomes: dict[str, ProviderOutcome],
        ctx: RunContext | None = None,
    ) -> dict[str, VerificationStatus]:
        """Stage V: a verdict for every claim a model added or used to refine a finding.

        With ``ctx`` the count of claims checked is reported as the ``verify claims`` task.
        """
        subjects: dict[str, _Subject] = {}
        verdicts: dict[str, VerificationStatus] = {}
        claims = [
            (provider, index, item.claim)
            for provider, outcome in outcomes.items()
            if outcome.reconciliation is not None
            for index, item in enumerate(outcome.reconciliation.items)
            if item.claim is not None and item.stance in (Stance.ADD, Stance.REFINE)
        ]
        counter = ctx.progress.task("verify claims", len(claims), "claims") if ctx is not None else None
        if counter is not None:
            await counter.start()
        for provider, index, claim in claims:
            verdicts[Aggregator.claim_key(provider, index)] = self._check(tool, claim, evidence, subjects)
            if counter is not None:
                # Only a subject this step looked at is named; a model's own text never reaches a display.
                known = subjects[claim.subject.casefold()].items
                await counter.advance(
                    item=f"{provider}: {known[0].report.subject[:80] if known else 'unknown subject'}"
                )
        if counter is not None:
            await counter.done(f"{len(claims)} claims checked")
        return verdicts

    def _check(
        self, tool: Tool[Any], claim: Claim, evidence: list[_Evidence], subjects: dict[str, _Subject]
    ) -> VerificationStatus:
        """Verify one claim: its subject, its identifiers, its premises, then the tool's own re-check.

        Intel only proves an identifier exists, not that it applies here, so the best an
        identifier can give is UNVERIFIABLE; one that neither the evidence nor intel knows is
        REFUTED, whatever the tool's re-check says, so a model never mints an identifier.
        """
        key = claim.subject.casefold()
        if key not in subjects:
            subjects[key] = self._subject(key, evidence)
        subject = subjects[key]
        if not subject.items:
            return VerificationStatus.REFUTED  # about something this step never looked at
        if not all(self._known(kind, value, subject) for kind, value in Aggregator.identifiers(claim)):
            return VerificationStatus.REFUTED
        if not claim.evidence_refs:
            return VerificationStatus.UNVERIFIABLE  # a claim that cites nothing cannot be checked
        if not set(claim.evidence_refs) <= subject.refs:
            return VerificationStatus.REFUTED  # it rests on evidence this subject does not have

        for item in subject.items:
            try:
                status = tool.recheck(claim, item.report, item.raw)
            except RECOVERABLE_ERRORS:  # a broken re-check means "cannot check", never a failed run
                log.warning("recheck in %s failed", tool.spec.name, exc_info=True)
                status = None
            if status is not None:
                return status
        return VerificationStatus.UNVERIFIABLE

    @classmethod
    def _subject(cls, key: str, evidence: list[_Evidence]) -> _Subject:
        """Every observation of one subject, the evidence IDs it has and the identifiers it names.

        A subject belongs to an observation when it is the report's subject or one its facts or
        findings name (a port of a scanned host), so a claim about ``host:tcp/22`` reaches the
        tool's re-check instead of being refuted as something the step never looked at.
        """
        items = [item for item in evidence if key in Aggregator.subjects_of(item.report)]
        refs = {fact.fact_id for item in items for fact in item.report.facts}
        refs |= {span for item in items for span in item.raw.untrusted_strings}
        texts = [
            *(text for item in items for text in cls._texts(item.report.model_dump(mode="json"))),
            *(text for item in items for text in item.raw.untrusted_strings.values()),
        ]
        found = Aggregator.identifiers_in(texts)
        return _Subject(items, frozenset(refs), frozenset((kind, value.upper()) for kind, value in found))

    def _known(self, kind: str, value: str, subject: _Subject) -> bool:
        """True when the identifier is in the subject's evidence or intel knows it."""
        if (kind, value.upper()) in subject.identifiers:
            return True
        lookups: dict[str, Callable[[str], bool]] = {
            "cve": self.intel.has_cve,
            "cwe": self.intel.has_cwe,
            "attack": self.intel.has_attack,
        }
        if kind not in lookups:
            return False  # CPE and GHSA IDs must come from the evidence itself
        try:
            return lookups[kind](value)
        except GVAError:
            return False  # a broken intel store vouches for nothing

    @classmethod
    def _texts(cls, value: Any) -> Iterator[str]:
        """Every string inside a JSON-like value, so an identifier is matched within one string only."""
        if isinstance(value, str):
            yield value
        elif isinstance(value, dict):
            for item in value.values():
                yield from cls._texts(item)
        elif isinstance(value, list):
            for item in value:
                yield from cls._texts(item)

    def _secret_values(self) -> list[str]:
        """Every non-empty secret in the settings, longest first so no secret is half-replaced."""
        found: set[str] = set()

        def walk(model: BaseModel) -> None:
            for name in type(model).model_fields:
                value = getattr(model, name, None)
                if isinstance(value, SecretStr):
                    secret = value.get_secret_value().strip()
                    if len(secret) >= 4:
                        found.add(secret)
                elif isinstance(value, BaseModel):
                    walk(value)

        walk(self.settings)
        return sorted(found, key=len, reverse=True)

    async def _publish_finding(self, ctx: RunContext, finding: Finding) -> None:
        await self._publish(ctx, "finding", finding.title, finding=finding.model_dump(mode="json"))

    @staticmethod
    async def _publish(
        ctx: RunContext, kind: EventKind, message: str, provider: str | None = None, **data: Any
    ) -> None:
        # Imported here: gva.core.run builds this pipeline, so a module-level import would be circular.
        from gva.core.run import RunEvent

        await ctx.events.publish(RunEvent(run_id=ctx.run_id, kind=kind, provider=provider, message=message, data=data))
