"""Builds the Pydantic AI agents the pipeline runs: blind analyst, reconciler and extractor.

Every agent gets its output validator from ``ClaimValidator``, so a model that invents an
evidence ID, an identifier, an out-of-scope host or deprecated advice is sent back with
``ModelRetry`` (bounded by ``Settings.llm_max_retries``). Agents that read target data get
no tools that act: no shell, no network, no writes.

Owned by Foundation Task 8. ``ReconcileDeps`` is complete; ``AgentFactory`` raises
``NotImplementedError`` until Task 8 fills it in.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import TYPE_CHECKING, TypeVar

from pydantic import BaseModel, Field

from gva.core.evidence import DetFinding, EvidencePack
from gva.core.findings import BlindAnalysis

if TYPE_CHECKING:
    from pydantic_ai import Agent
    from pydantic_ai.models import Model

    from gva.core.findings import Reconciliation
    from gva.llm.providers import ProviderRegistry
    from gva.llm.validators import ClaimValidator
    from gva.settings import Settings

T = TypeVar("T", bound=BaseModel)


class ReconcileDeps(BaseModel):
    """What the reconcile agent sees: the evidence pack, its own blind claims (None in seeded
    mode) and the deterministic findings it must take a stance on."""

    pack: EvidencePack
    blind: BlindAnalysis | None = None
    det_findings: list[DetFinding] = Field(default_factory=list)


class AgentFactory:
    """Makes provider-specific agents with GVA's instructions and validators attached.

    Low-capacity providers (Ollama) get a two-step path: a free-text agent first, then
    ``extract`` into the output model.
    """

    def __init__(self, registry: ProviderRegistry, settings: Settings) -> None:
        raise NotImplementedError("Task 8")

    def blind(self, provider: str, validator: ClaimValidator) -> Agent[EvidencePack, BlindAnalysis]:
        """Agent for stage B: sees facts and quarantined spans, never deterministic verdicts."""
        raise NotImplementedError("Task 8")

    def reconcile(self, provider: str, validator: ClaimValidator) -> Agent[ReconcileDeps, Reconciliation]:
        """Agent for stage R: takes a stance (agree, dispute, add, refine) on each deterministic finding."""
        raise NotImplementedError("Task 8")

    def extract(self, provider: str, output_type: type[T]) -> Agent[None, T]:
        """A tool-less extractor that turns quarantined free text into ``output_type``."""
        raise NotImplementedError("Task 8")

    @contextmanager
    def override_model(self, model: Model) -> Iterator[None]:
        """Within the block every agent this factory builds uses ``model`` (tests use stub models)."""
        raise NotImplementedError("Task 8")
        yield  # pragma: no cover
