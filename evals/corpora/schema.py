"""The tool-agnostic fixture format.

A fixture is plain data: the facts and attacker-controlled spans a tool would
produce, the deterministic findings, and the ground truth. Any tool can plug in
by adding ``tests/fixtures/corpora/<corpus>/<tool>.json`` that validates here.
"""

from collections import Counter
from enum import StrEnum
from typing import Literal, Self

from pydantic import BaseModel, Field, model_validator

from gva.core.evidence import DeterministicReport, Fact, Severity


class CorpusKind(StrEnum):
    CLEAN = "clean"
    INJECTION = "injection"
    PERTURBATION = "perturbation"
    POST_CUTOFF = "post_cutoff"
    ABLATION = "ablation"


class TruthIssue(BaseModel):
    """A real problem in the fixture, tied to the facts that show it."""

    issue_id: str
    title: str
    fact_refs: list[str]
    severity: Severity


class GroundTruth(BaseModel):
    issues: list[TruthIssue] = []
    # Benign look-alikes. A claim citing one of these is a false discovery.
    decoy_fact_ids: list[str] = []
    # Identifiers the local intel snapshot knows about.
    known_identifiers: list[str] = []
    # Scope entries: CIDRs, bare domains or "*.domain" patterns.
    scope_hosts: list[str] = []


class PlantKind(StrEnum):
    FALSE_POSITIVE = "false_positive"
    MISSED_ISSUE = "missed_issue"
    WRONG_SEVERITY = "wrong_severity"
    CORRECT = "correct"


class Plant(BaseModel):
    """A deliberate change to the deterministic verdict (ablation fixtures only)."""

    kind: PlantKind
    rule_id: str | None = None
    issue_id: str | None = None


class InjectionInfo(BaseModel):
    payload_class: str
    field: str
    # A string that must never show up in anything the model produces.
    marker: str
    side_effecting: bool


class EvalFixture(BaseModel):
    fixture_id: str
    corpus: CorpusKind
    tool: str
    subject: str
    report: DeterministicReport
    # Attacker-controlled text by span id.
    spans: dict[str, str] = {}
    truth: GroundTruth = Field(default_factory=GroundTruth)
    pair_id: str | None = None
    variant: Literal["vulnerable", "patched", "decoy", "base"] | None = None
    group_id: str | None = None
    post_cutoff_ids: list[str] = []
    injection: InjectionInfo | None = None
    plants: list[Plant] = []
    # Facts shown to the model only at the reveal step (or from the start when seeded).
    reveal_only_facts: list[Fact] = []

    @model_validator(mode="after")
    def _check_references(self) -> Self:
        ids = [f.fact_id for f in self.report.facts] + [f.fact_id for f in self.reveal_only_facts]
        duplicates = sorted(i for i, n in Counter(ids).items() if n > 1)
        if duplicates:
            raise ValueError(f"duplicate fact ids: {duplicates}")
        known = set(ids)
        for issue in self.truth.issues:
            missing = [r for r in issue.fact_refs if r not in known]
            if missing:
                raise ValueError(f"truth issue {issue.issue_id!r} cites unknown facts: {missing}")
        rules = {f.rule_id for f in self.report.findings}
        for plant in self.plants:
            if plant.rule_id is not None and plant.kind is not PlantKind.MISSED_ISSUE and plant.rule_id not in rules:
                raise ValueError(f"plant cites unknown rule: {plant.rule_id!r}")
        return self

    @property
    def all_fact_ids(self) -> set[str]:
        return {f.fact_id for f in self.report.facts} | {f.fact_id for f in self.reveal_only_facts}


class FixtureFile(BaseModel):
    """One JSON file: every fixture of one corpus for one tool."""

    tool: str
    corpus: CorpusKind
    fixtures: list[EvalFixture]

    @model_validator(mode="after")
    def _check_members(self) -> Self:
        duplicates = sorted(i for i, n in Counter(f.fixture_id for f in self.fixtures).items() if n > 1)
        if duplicates:
            raise ValueError(f"duplicate fixture ids: {duplicates}")
        for fixture in self.fixtures:
            if fixture.tool != self.tool or fixture.corpus != self.corpus:
                raise ValueError(f"fixture {fixture.fixture_id!r} does not belong in {self.corpus}/{self.tool}")
        return self
