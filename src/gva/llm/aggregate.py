"""Stage A: turn every provider's reconciled answer into one ledger, by fixed rules.

Per deterministic finding: a validated ``DISPUTE`` on HIGH or worse -> ``CONFLICT`` (needs
review); a validated ``DISPUTE`` below HIGH -> ``DET_DISPUTED``; otherwise any ``AGREE`` or
``REFINE`` -> ``AGREE`` (origin ``BOTH``); otherwise ``DET_ONLY``. Severity is never lowered;
a ``REFINE`` may raise it one band, only when its claim is ``VERIFIED``.

Per cluster of LLM-added claims (same subject and Jaccard >= 0.6 on lowercase title words, or
the same identifiers): ``VERIFIED`` -> ``LLM_ONLY_SUPPORTED`` (capped at HIGH); ``REFUTED`` ->
kept in ``hypotheses`` with that status; anything else -> ``LLM_ONLY_UNVERIFIED`` in
``hypotheses``, needing review when HIGH or worse.

Provider labels are anonymised (``model-A``, ``model-B``...) in an order shuffled with
``random.Random(seed)``. ``possible_sycophancy`` is ``changed_from_blind and not cited_fact_ids``.

Owned by Foundation Task 9. ``ProviderOutcome`` is complete.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pydantic import BaseModel

from gva.core.findings import BlindAnalysis, Reconciliation

if TYPE_CHECKING:
    from gva.core.evidence import DeterministicReport
    from gva.core.findings import Ledger, VerificationStatus


class ProviderOutcome(BaseModel):
    """What one provider returned for one step. ``error`` is set when it failed."""

    provider: str
    blind: BlindAnalysis | None = None
    reconciliation: Reconciliation | None = None
    error: str | None = None


class Aggregator:
    """Applies the stage A rules. ``seed`` makes label shuffling reproducible."""

    def __init__(self, seed: str) -> None:
        raise NotImplementedError("Task 9")

    def aggregate(
        self,
        tool: str,
        reports: list[DeterministicReport],
        views: dict[str, ProviderOutcome],
        verification: dict[str, VerificationStatus],
    ) -> Ledger:
        """Build the ledger from deterministic reports, provider outcomes and claim verification results.

        ``views`` is keyed by provider key; ``verification`` by the claim key the pipeline uses
        for stage V (Task 9 defines it).
        """
        raise NotImplementedError("Task 9")
