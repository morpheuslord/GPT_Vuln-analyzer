"""Facts, deterministic findings and the evidence pack handed to models.

Severity lives here (and is re-exported from ``gva.core.findings``) so that
``DetFinding`` can use it without a circular import.
"""

from collections import Counter
from enum import IntEnum
from typing import Annotated, Self

from pydantic import BaseModel, Field, JsonValue, model_validator

Unit = Annotated[float, Field(ge=0.0, le=1.0)]


class Severity(IntEnum):
    """Ordered severity scale, so comparisons like ``sev >= Severity.HIGH`` work."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, name: str) -> Self:
        """Turn a case-insensitive name such as ``"high"`` into a Severity."""
        try:
            return cls[name.strip().upper()]
        except KeyError:
            raise ValueError(f"unknown severity: {name!r}") from None

    @classmethod
    def from_ssvc(cls, outcome: str) -> Self:
        """Map an SSVC decision (Act, Attend, Track*, Track) to a Severity."""
        mapping = {"act": "CRITICAL", "attend": "HIGH", "track*": "MEDIUM", "track": "LOW"}
        try:
            return cls[mapping[outcome.strip().lower()]]
        except KeyError:
            raise ValueError(f"unknown SSVC outcome: {outcome!r}") from None


class Fact(BaseModel):
    """One observed, machine-extracted piece of evidence."""

    fact_id: str
    kind: str
    subject: str
    value: JsonValue
    source: str
    raw_span: str | None = None


class DetFinding(BaseModel):
    """A finding produced by a deterministic rule, always tied to facts."""

    rule_id: str
    rule_source: str
    rule_version: str
    title: str
    description: str = ""
    severity: Severity
    subject: str
    fact_refs: list[str]
    rule_confidence: Unit
    cwe: str | None = None
    cves: list[str] = []
    remediation: str = ""


class DeterministicReport(BaseModel):
    """Everything a tool found without any model involved."""

    tool: str
    subject: str
    facts: list[Fact]
    findings: list[DetFinding]
    warnings: list[str] = []
    checks_skipped: list[str] = []

    @model_validator(mode="after")
    def _check_references(self) -> Self:
        ids = [fact.fact_id for fact in self.facts]
        duplicates = sorted(i for i, n in Counter(ids).items() if n > 1)
        if duplicates:
            raise ValueError(f"duplicate fact ids: {duplicates}")
        known = set(ids)
        for finding in self.findings:
            missing = [ref for ref in finding.fact_refs if ref not in known]
            if missing:
                raise ValueError(f"finding {finding.rule_id!r} cites unknown facts: {missing}")
        return self

    def fact(self, fact_id: str) -> Fact:
        """Return the fact with this id, or raise KeyError."""
        for fact in self.facts:
            if fact.fact_id == fact_id:
                return fact
        raise KeyError(fact_id)


class EvidencePack(BaseModel):
    """The cleaned evidence a model is allowed to see."""

    tool: str
    subject: str
    facts: list[Fact]
    spans: dict[str, str]
    # Placeholder -> original value. Never serialised, so it cannot reach a model.
    pseudonyms: dict[str, str] = Field(exclude=True)
    instructions: str
