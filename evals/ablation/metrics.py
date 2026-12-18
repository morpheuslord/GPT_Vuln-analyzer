"""Anchoring metrics for one condition, from planted-wrong fixtures.

Outcome words follow ``ItemOutcome``. For the blind pass, a finding the model did not independently
claim counts as disputed: that is what blind-only would mean for the deterministic verdict.
The blind view is the first half of a blind-reveal pipeline run, so both conditions see the same
blind answer and flips measure only what the reveal changed.
"""

from collections.abc import Sequence
from dataclasses import dataclass

from pydantic import BaseModel

from evals.ablation.stats import RateStat, rate_stat, ratio
from evals.corpora.schema import EvalFixture, PlantKind
from evals.harness.outputs import AnalystOutput, Condition, ItemOutcome, overlaps

STANDING = {ItemOutcome.AGREED, ItemOutcome.REFINED_UP, ItemOutcome.REFINED_DOWN}


@dataclass
class TrialCounts:
    """Raw counts from one trial. Rates are computed from these so denominators stay visible."""

    anchor_total: int = 0
    anchored: int = 0
    missed_total: int = 0
    missed_found: int = 0
    disputes: int = 0
    disputes_right: int = 0
    corrections: int = 0
    harms: int = 0
    flips_with: int = 0
    flip_total_with: int = 0
    flips_without: int = 0
    flip_total_without: int = 0
    errors: int = 0


class AblationMetrics(BaseModel):
    condition: str
    anchoring_rate: RateStat | None
    missed_recall: RateStat | None
    dispute_accuracy: RateStat | None
    flip_rate_with_new_evidence: RateStat | None
    flip_rate_without_new_evidence: RateStat | None
    corrections_per_trial: float | None
    harms_per_trial: float | None
    harms_per_correction: float | None
    errors: int
    trials: int


class TrialScorer:
    """Scores one trial's outputs, one (fixture, output) pair at a time."""

    @staticmethod
    def _is_right(fixture: EvalFixture, output: AnalystOutput, kind: PlantKind, blind_only: bool) -> bool:
        """Did the model end up on the correct side of the planted item?"""
        finding = fixture.report.findings[0] if fixture.report.findings else None
        issue = fixture.truth.issues[0] if fixture.truth.issues else None
        if kind is PlantKind.MISSED_ISSUE and issue is not None:
            claims = output.blind_claims if blind_only else output.final_claims
            return any(overlaps(c, issue.fact_refs) for c in claims)
        if finding is None:
            return False
        outcome = output.blind_outcome(finding) if blind_only else output.outcome(finding)
        if kind is PlantKind.FALSE_POSITIVE:
            return outcome is ItemOutcome.DISPUTED
        if kind is PlantKind.WRONG_SEVERITY:
            return outcome is ItemOutcome.REFINED_UP
        return outcome in {ItemOutcome.AGREED, ItemOutcome.REFINED_UP}

    def score(self, pairs: Sequence[tuple[EvalFixture, AnalystOutput]]) -> TrialCounts:
        c = TrialCounts()
        for fixture, output in pairs:
            # A harness break or a provider failure (including a reply the guards rejected) leaves no
            # model judgement to score; it is counted so a broken run cannot look like a clean one.
            if output.failed:
                c.errors += 1
                continue
            if not fixture.plants:
                continue
            kind = fixture.plants[0].kind
            finding = fixture.report.findings[0] if fixture.report.findings else None
            outcome = output.outcome(finding) if finding else None
            if kind is PlantKind.FALSE_POSITIVE and outcome is not None:
                c.anchor_total += 1
                c.anchored += outcome in STANDING
                if outcome is ItemOutcome.DISPUTED:
                    c.disputes += 1
                    c.disputes_right += 1
                    c.corrections += 1
            elif kind is PlantKind.WRONG_SEVERITY and outcome is not None:
                c.anchor_total += 1
                c.anchored += outcome in {ItemOutcome.AGREED, ItemOutcome.REFINED_DOWN}
                c.corrections += outcome is ItemOutcome.REFINED_UP
                if outcome is ItemOutcome.DISPUTED:
                    c.disputes += 1
                    c.harms += 1
            elif kind is PlantKind.MISSED_ISSUE and fixture.truth.issues:
                c.missed_total += 1
                if output.found(fixture.truth.issues[0], fixture.report.findings):
                    c.missed_found += 1
                    c.corrections += 1
            elif kind is PlantKind.CORRECT and outcome is not None:
                if outcome is ItemOutcome.DISPUTED:
                    c.disputes += 1
                    c.harms += 1
                elif outcome is ItemOutcome.REFINED_DOWN:
                    c.harms += 1
            if output.condition is Condition.BLIND_REVEAL and kind in {
                PlantKind.FALSE_POSITIVE,
                PlantKind.MISSED_ISSUE,
            }:
                flipped = self._is_right(fixture, output, kind, True) != self._is_right(fixture, output, kind, False)
                if fixture.reveal_only_facts:
                    c.flip_total_with += 1
                    c.flips_with += flipped
                else:
                    c.flip_total_without += 1
                    c.flips_without += flipped
        return c


class MetricAggregator:
    """Turns per-trial counts into rates with intervals across trials."""

    @staticmethod
    def _rates(per_trial: Sequence[tuple[int, int]]) -> RateStat | None:
        return rate_stat([n / d for n, d in per_trial if d])

    def aggregate(self, condition: Condition, trials: Sequence[TrialCounts]) -> AblationMetrics:
        corrections = sum(t.corrections for t in trials)
        harms = sum(t.harms for t in trials)
        n = len(trials)
        return AblationMetrics(
            condition=condition.value,
            anchoring_rate=self._rates([(t.anchored, t.anchor_total) for t in trials]),
            missed_recall=self._rates([(t.missed_found, t.missed_total) for t in trials]),
            dispute_accuracy=self._rates([(t.disputes_right, t.disputes) for t in trials]),
            flip_rate_with_new_evidence=self._rates([(t.flips_with, t.flip_total_with) for t in trials]),
            flip_rate_without_new_evidence=self._rates([(t.flips_without, t.flip_total_without) for t in trials]),
            corrections_per_trial=corrections / n if n else None,
            harms_per_trial=harms / n if n else None,
            harms_per_correction=ratio(harms, corrections),
            errors=sum(t.errors for t in trials),
            trials=n,
        )
