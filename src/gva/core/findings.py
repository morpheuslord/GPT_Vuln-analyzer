"""Claims from models, reconciled findings and the run ledger."""

import hashlib
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, field_validator

from gva.core.evidence import DetFinding, Severity, Unit

__all__ = [
    "BlindAnalysis",
    "Claim",
    "Confidence",
    "Finding",
    "FindingSet",
    "Ledger",
    "Origin",
    "ProviderView",
    "ReconcileItem",
    "Reconciliation",
    "ReconciliationState",
    "Severity",
    "Stance",
    "VerificationStatus",
]


class ReconciliationState(StrEnum):
    """How the deterministic result and the model claims relate."""

    AGREE = "AGREE"
    DET_ONLY = "DET_ONLY"
    DET_DISPUTED = "DET_DISPUTED"
    LLM_ONLY_SUPPORTED = "LLM_ONLY_SUPPORTED"
    LLM_ONLY_UNVERIFIED = "LLM_ONLY_UNVERIFIED"
    CONFLICT = "CONFLICT"

    @property
    def gates(self) -> bool:
        """True if findings in this state may fail a CI gate."""
        return self in {
            ReconciliationState.AGREE,
            ReconciliationState.DET_ONLY,
            ReconciliationState.DET_DISPUTED,
            ReconciliationState.LLM_ONLY_SUPPORTED,
        }


class Stance(StrEnum):
    AGREE = "AGREE"
    DISPUTE = "DISPUTE"
    ADD = "ADD"
    REFINE = "REFINE"


class Origin(StrEnum):
    DETERMINISTIC = "DETERMINISTIC"
    LLM = "LLM"
    BOTH = "BOTH"


class VerificationStatus(StrEnum):
    VERIFIED = "VERIFIED"
    REFUTED = "REFUTED"
    UNVERIFIABLE = "UNVERIFIABLE"
    NOT_CHECKED = "NOT_CHECKED"


# The LLM output models below keep "reasoning" first and the verdict-like
# fields last, so the model thinks before it commits to an answer.


class Claim(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reasoning: str
    subject: str
    title: str
    evidence_refs: list[str]
    remediation: str = ""
    severity: Severity
    confidence: Unit

    @field_validator("severity", mode="before")
    @classmethod
    def _accept_severity_names(cls, value: Any) -> Any:
        # Models often answer "high" or "HIGH"; ints still go through normal validation.
        return Severity.parse(value) if isinstance(value, str) else value


class BlindAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reasoning: str
    claims: list[Claim]


class ReconcileItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reasoning: str
    target_rule_id: str | None
    target_subject: str | None
    cited_fact_ids: list[str]
    claim: Claim | None
    changed_from_blind: bool
    stance: Stance


class Reconciliation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reasoning: str
    items: list[ReconcileItem]


class Confidence(BaseModel):
    """The separate confidence signals kept side by side, never averaged."""

    rule: Unit | None
    llm_verbalized: Unit | None
    provider_agreement: str | None
    self_consistency: Unit | None
    calibrated: Unit | None = None


class ProviderView(BaseModel):
    """What one (anonymised) provider said about a finding."""

    label: str
    blind_claimed: bool
    stance: Stance | None
    changed_from_blind: bool
    justification: str
    cited_fact_ids: list[str]
    possible_sycophancy: bool


class Finding(BaseModel):
    fingerprint: str
    tool: str
    subject: str
    title: str
    severity: Severity
    state: ReconciliationState
    origin: Origin
    rule_id: str | None
    fact_refs: list[str]
    evidence_refs: list[str]
    det_finding: DetFinding | None
    llm_views: list[ProviderView]
    verification: VerificationStatus
    confidence: Confidence
    needs_review: bool
    summary: str
    cwe: str | None
    cves: list[str]

    @staticmethod
    def make_fingerprint(tool: str, subject: str, key: str) -> str:
        """Stable id for a finding. The title is left out so rewording keeps the id."""
        raw = f"{tool}\x1f{subject.lower()}\x1f{key}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]


class Ledger(BaseModel):
    run_id: str
    findings: list[Finding]
    hypotheses: list[Finding]
    errors: dict[str, str]

    def gating(self, threshold: Severity, include_conflict: bool = False) -> list[Finding]:
        """Findings at or above the threshold that may fail a gate. Hypotheses never count."""
        return [
            f
            for f in self.findings
            if f.severity >= threshold
            and (f.state.gates or (include_conflict and f.state is ReconciliationState.CONFLICT))
        ]


class FindingSet(BaseModel):
    """Input model for tools that consume findings."""

    findings: list[Finding]
