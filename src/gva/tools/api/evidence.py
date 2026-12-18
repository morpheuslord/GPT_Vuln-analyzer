"""What the LLM may see for the api tool: facts and a few quarantined response bodies, never verdicts."""

from __future__ import annotations

from typing import TYPE_CHECKING

from gva.core.evidence import DeterministicReport, DetFinding, EvidencePack
from gva.core.tool import RawObservation

if TYPE_CHECKING:
    from gva.llm.quarantine import Quarantine


class ApiEvidenceBuilder:
    """Builds the evidence pack. Object IDs are already neutral labels in the facts; tokens never get this far."""

    INSTRUCTIONS = (
        "You are reviewing differential test results for a REST or GraphQL API. You may (1) label response fields "
        "that look like owner, tenant or sensitive data, using the api.field facts; (2) judge ambiguous diffs, "
        "such as intentionally public data versus a leak, using facts with ambiguous=true; (3) propose business-logic "
        "hypotheses. You may flag, never clear or confirm: only a deterministic replay confirms. To test a "
        "hypothesis, call request_replay with an operation id, an actor identity, a victim identity and an object "
        "label (obj-N) from the facts. Cite fact ids for every claim. Do not invent identifiers or hosts."
    )
    MAX_SPANS = 12
    VERDICT_KINDS = frozenset({"api.oracle", "api.lint"})

    def __init__(self, instructions: str | None = None) -> None:
        self.instructions = instructions or self.INSTRUCTIONS

    def build(
        self, report: DeterministicReport, raw: RawObservation, quarantine: Quarantine
    ) -> tuple[EvidencePack, list[DetFinding]]:
        """Facts without findings (so the blind pass sees no verdicts), plus a bounded set of body spans."""
        ambiguous = sorted(
            f.fact_id
            for f in report.facts
            if f.kind == "api.replay" and isinstance(f.value, dict) and f.value.get("ambiguous")
        )
        rest = [key for key in raw.untrusted_strings if key not in ambiguous]
        chosen = [key for key in [*ambiguous, *rest] if key in raw.untrusted_strings][: self.MAX_SPANS]
        # Rule hits and lint results are verdicts, so they stay out of the blind pass; raw observations stay in.
        facts = [f for f in report.facts if f.kind not in self.VERDICT_KINDS]
        slim = DeterministicReport(tool=report.tool, subject=report.subject, facts=facts, findings=[])
        return quarantine.build(slim, {key: raw.untrusted_strings[key] for key in chosen}, self.instructions)
