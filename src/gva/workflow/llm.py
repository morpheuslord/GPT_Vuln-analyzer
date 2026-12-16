"""The LLM stages of a step: one batch of evidence per chunk, one ledger for the whole step."""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING, Any

from gva.core.findings import Ledger
from gva.settings import LLMMode

if TYPE_CHECKING:
    from gva.core.evidence import DeterministicReport
    from gva.core.pipeline import HybridPipeline
    from gva.core.run import RunContext
    from gva.core.tool import RawObservation, Tool
    from gva.settings import Settings
    from gva.workflow.schema import LLMConfig, Step


class StepLlmStage:
    """Resolves a step's LLM settings and runs the pipeline over its observations in chunks.

    Claims and verdicts stay per subject: chunking only decides how many subjects share a
    model call, and the findings from every chunk are simply joined.
    """

    def __init__(self, pipeline: HybridPipeline, settings: Settings, workflow_llm: LLMConfig) -> None:
        self._pipeline = pipeline
        self._settings = settings
        self._workflow_llm = workflow_llm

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
        """Return the step's ledger. Pipeline failures are recorded in it, never raised."""
        merged = Ledger(run_id=ctx.run_id, findings=[], hypotheses=[], errors={})
        if not observations:
            return merged
        size = self.batch_size_for(step)
        step_ctx = _with_llm(ctx, self.mode_for(step, tool), self.providers_for(step))
        for start in range(0, len(observations), size):
            chunk = observations[start : start + size]
            try:
                ledger = await self._pipeline.run(tool, chunk, step_ctx)
            except Exception as exc:
                merged.errors[f"{step.id}[{start // size}]"] = str(exc)
                continue
            merged.findings.extend(ledger.findings)
            merged.hypotheses.extend(ledger.hypotheses)
            merged.errors.update({f"{step.id}: {key}": value for key, value in ledger.errors.items()})
        return merged


def _with_llm(ctx: RunContext, mode: LLMMode, providers: list[str]) -> RunContext:
    return replace(ctx, llm_mode=mode, providers=providers)
