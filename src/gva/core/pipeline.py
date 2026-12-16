"""The hybrid pipeline every tool inherits: stages Q, B, R, V, A and O after the tool's own D.

Q quarantines evidence; B asks each provider for claims blind (facts and spans, no verdicts);
R reveals the deterministic findings and asks for a stance on each; V re-checks every claim
the model added; A anonymises, shuffles and clusters the providers' answers into one ledger;
O is the ``Ledger`` itself. The model may add and may flag, but never deletes or lowers a
deterministic finding.

Owned by Foundation Task 9.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from gva.core.evidence import DeterministicReport
    from gva.core.findings import Ledger
    from gva.core.run import RunContext
    from gva.core.tool import RawObservation, Tool
    from gva.intel.lookup import IntelLookup
    from gva.intel.standards import Standards
    from gva.llm.agents import AgentFactory
    from gva.settings import Settings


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
    """

    def __init__(
        self,
        factory: AgentFactory,
        settings: Settings,
        standards: Standards,
        intel: IntelLookup,
    ) -> None:
        raise NotImplementedError("Task 9")

    async def run(
        self,
        tool: Tool[Any],
        observations: list[tuple[RawObservation, DeterministicReport]],
        ctx: RunContext,
    ) -> Ledger:
        """Run stages Q to O over the observations and return one ledger for them."""
        raise NotImplementedError("Task 9")
