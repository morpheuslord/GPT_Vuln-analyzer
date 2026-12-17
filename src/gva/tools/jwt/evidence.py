"""Builds the evidence pack the LLM sees for a token: decoded JSON, no signature, no raw token."""

from __future__ import annotations

from gva.core.evidence import DeterministicReport, DetFinding, EvidencePack
from gva.core.tool import RawObservation
from gva.llm.quarantine import Quarantine

INSTRUCTIONS = (
    "You are reviewing an already decoded JSON Web Token. You see the header and claims as facts; the raw token, "
    "its signature and any secret are not available and must not be guessed. Cover only what the rules cannot: what "
    "custom claims (roles, scopes, tenant or user identifiers) could mean for privilege or object-level access, and "
    "whether the token looks like an ID token being used as an access token or the reverse. Label every hypothesis "
    "'requires server-side verification'. Never suggest forging, re-signing or modifying a token. Do not repeat or "
    "invent claim values, identifiers or counts; cite fact IDs."
)


class JwtEvidenceBuilder:
    """Turns the deterministic report into a quarantined pack."""

    def __init__(self, quarantine: Quarantine) -> None:
        self.quarantine = quarantine

    def build(self, report: DeterministicReport, raw: RawObservation) -> tuple[EvidencePack, list[DetFinding]]:
        """String values of header and claim facts are attacker text; they go through quarantine as spans.

        Per the span convention, each span is keyed by the ID of the fact that carries it.
        """
        spans = {
            fact.fact_id: fact.value
            for fact in report.facts
            if fact.kind in {"jwt.header", "jwt.claim"} and isinstance(fact.value, str)
        }
        return self.quarantine.build(report, spans, INSTRUCTIONS)
