"""The LLM stages of a step: one batch of evidence per chunk, one ledger for the whole step."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import TYPE_CHECKING, Any, Protocol

from gva.core.findings import Ledger
from gva.core.run import RUN_FAILURES
from gva.errors import GVAError
from gva.settings import LLMMode

if TYPE_CHECKING:
    from gva.core.evidence import DeterministicReport
    from gva.core.run import RunContext
    from gva.core.tool import RawObservation, Tool
    from gva.settings import Settings
    from gva.workflow.schema import LLMConfig, Step


# Splits provider names into usable ones and a reason for each unusable one (no key, unknown name).
UsableProviders = Callable[[list[str]], tuple[list[str], dict[str, str]]]


class StepPipeline(Protocol):
    """What a step needs from the pipeline: observations in, one ledger out.

    ``HybridPipeline`` is the real one; the engine may hand over a stand-in that builds it lazily.
    """

    async def run(
        self, tool: Tool[Any], observations: list[tuple[RawObservation, DeterministicReport]], ctx: RunContext
    ) -> Ledger: ...


class StepLlmStage:
    """Resolves a step's LLM settings and runs the pipeline over its observations in chunks.

    Claims and verdicts stay per subject: chunking only decides how many subjects share a
    model call, and the findings from every chunk are simply joined.

    The pipeline is also what turns deterministic findings into ledger findings, so a chunk
    whose LLM stages blow up is run again with the LLM off: the model may fail, but the
    deterministic findings are never dropped. Only when even that fails does the step fail.
    """

    def __init__(
        self,
        pipeline: StepPipeline,
        settings: Settings,
        workflow_llm: LLMConfig,
        usable: UsableProviders | None = None,
    ) -> None:
        """``usable`` filters provider names the way ``Runner`` does; without it every name is kept."""
        self._pipeline = pipeline
        self._settings = settings
        self._workflow_llm = workflow_llm
        self._usable = usable

    def mode_for(self, step: Step, tool: Tool[Any]) -> LLMMode:
        """Step setting, then workflow, then settings; no providers at all means off."""
        if not tool.spec.llm_enabled:
            return LLMMode.OFF
        for source in (step.llm, self._workflow_llm):
            if source is not None and source.mode is not None:
                return source.mode
        if self._settings.llm_mode is not None:
            return self._settings.llm_mode
        return LLMMode.BLIND_REVEAL if self.providers_for(step) else LLMMode.OFF

    def providers_for(self, step: Step) -> list[str]:
        for source in (step.llm, self._workflow_llm):
            if source is not None and source.providers is not None:
                return list(source.providers)
        return list(self._settings.providers)

    def batch_size_for(self, step: Step) -> int:
        for source in (step.llm, self._workflow_llm):
            if source is not None and source.batch_hosts is not None:
                return source.batch_hosts
        return self._settings.batch_hosts

    async def run(
        self,
        step: Step,
        tool: Tool[Any],
        observations: list[tuple[RawObservation, DeterministicReport]],
        ctx: RunContext,
    ) -> Ledger:
        """Return the step's ledger.

        LLM failures are recorded in ``Ledger.errors``. If a chunk cannot be processed even with
        the LLM off, ``GVAError`` is raised, because its deterministic findings would be lost.
        """
        merged = Ledger(run_id=ctx.run_id, findings=[], hypotheses=[], errors={})
        if not observations:
            return merged
        size = self.batch_size_for(step)
        mode, providers = self.mode_for(step, tool), self.providers_for(step)
        if mode is not LLMMode.OFF and providers and self._usable is not None:
            providers, unusable = self._usable(providers)
            merged.errors.update({f"{step.id}: provider {name}": why for name, why in unusable.items()})
            if not providers:
                mode = LLMMode.OFF
        step_ctx = _with_llm(ctx, mode, providers)
        chunks = range(0, len(observations), size)
        # A step's observations go through the pipeline in chunks; the count shows how far it got.
        counter = ctx.progress.task("llm chunks", len(chunks), "chunks") if len(chunks) > 1 else None
        if counter is not None:
            await counter.start()
        for start in chunks:
            chunk = observations[start : start + size]
            label = f"{step.id}[{start // size}]"
            try:
                ledger = await self._pipeline.run(tool, chunk, step_ctx)
            except RUN_FAILURES as exc:
                merged.errors[label] = f"{type(exc).__name__}: {exc}"
                # Only the error's type: its text can quote a provider's answer or a credential.
                await ctx.progress.warning(
                    f"{label}: the LLM stages failed ({type(exc).__name__}); keeping the deterministic findings"
                )
                ledger = await self._deterministic_only(tool, chunk, step_ctx, label, mode)
            merged.findings.extend(ledger.findings)
            merged.hypotheses.extend(ledger.hypotheses)
            merged.errors.update({f"{step.id}: {key}": value for key, value in ledger.errors.items()})
            if counter is not None:
                await counter.advance(item=f"{label}: {len(chunk)} observations")
        if counter is not None:
            await counter.done()
        return merged

    async def _deterministic_only(
        self,
        tool: Tool[Any],
        chunk: list[tuple[RawObservation, DeterministicReport]],
        ctx: RunContext,
        label: str,
        mode: LLMMode,
    ) -> Ledger:
        """Run a chunk again with the LLM off so its deterministic findings still reach the ledger."""
        if mode is LLMMode.OFF:
            raise GVAError(f"{label}: the deterministic findings could not be recorded (the pipeline failed)")
        try:
            return await self._pipeline.run(tool, chunk, _with_llm(ctx, LLMMode.OFF, []))
        except Exception as exc:
            raise GVAError(
                f"{label}: the deterministic findings could not be recorded: {type(exc).__name__}: {exc}"
            ) from exc


def _with_llm(ctx: RunContext, mode: LLMMode, providers: list[str]) -> RunContext:
    return replace(ctx, llm_mode=mode, providers=providers)
