"""Firewall anomaly analysis (shadowing, redundancy, correlation, generalisation).

The taxonomy is the one from Al-Shaer and Hamed. Instead of comparing rules pairwise only,
every rule gets an *effective region*: the packets it matches minus everything an earlier
terminal rule already took. That makes multi-rule anomalies (a rule hidden by the union of
several earlier rules) fall out of the same arithmetic, as in FIREMAN-style analysis.

Soundness rule: only terminal, fully modelled rules ever cover or hand over packets. A rule
that uses a match the model cannot represent is analysed, but never trusted as a coverer.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel

from gva.tools.config_audit.model import FirewallPolicy, FwRule, RuleChain
from gva.tools.config_audit.spaces import DIMENSIONS, Box

AnomalyKind = Literal["shadowing", "redundancy", "correlation", "generalisation"]

POLICY_VERDICT = {"accept": "permit", "drop": "deny"}
# Check the most selective dimensions first so most pairs are rejected after one comparison.
CHECK_ORDER = tuple(DIMENSIONS.index(d) for d in ("dport", "src", "dst", "proto", "sport", "iif", "oif", "state"))
# Work units: a bounding-box test costs one, a full box comparison on a fragment costs this many.
BOX_COST = 4


class Anomaly(BaseModel):
    """One anomaly. ``rule_ids[0]`` is the rule the anomaly is about; the rest are the rules involved."""

    kind: AnomalyKind
    rule_ids: list[str]
    detail: str
    multi_rule: bool = False


class AnalysisResult(BaseModel):
    """The anomalies found and the reasons any part of the policy was not analysed."""

    anomalies: list[Anomaly] = []
    skipped: list[str] = []


class _BudgetSpent(Exception):
    """Raised inside a chain run when the shared work budget is used up."""


class WorkBudget:
    """Counts box comparisons across a whole analysis so it always ends in bounded time.

    The analysis is quadratic in the rules of a chain and can multiply further when a rule
    breaks into many fragments. A per-chain rule limit alone does not bound many large chains,
    so every pairwise test and fragment operation spends units from this shared budget.
    No clock is involved, which keeps ``Tool.analyse`` deterministic.
    """

    def __init__(self, units: int) -> None:
        self.left = units

    def spend(self, units: int = 1) -> None:
        self.left -= units
        if self.left < 0:
            raise _BudgetSpent

    @property
    def spent(self) -> bool:
        return self.left < 0


class _ChainRun:
    """The analysis of one chain. Holds the per-rule state so the passes stay short."""

    def __init__(self, chain: RuleChain, max_pieces: int, max_anomalies: int, budget: WorkBudget) -> None:
        self.chain = chain
        self.budget = budget
        self.rules = [r for r in chain.rules if not r.box.is_empty]
        self.bboxes = [tuple((s.ranges[0][0], s.ranges[-1][1]) for s in r.box.sets) for r in self.rules]
        self.max_pieces = max_pieces
        self.max_anomalies = max_anomalies
        self.effective: list[list[Box] | None] = []
        self.dead: set[int] = set()
        self.anomalies: list[Anomaly] = []
        self.skipped: list[str] = []

    def near(self, a: int, b: int) -> bool:
        """Cheap bounding-box test; false means the two rules cannot overlap."""
        self.budget.spend()
        x, y = self.bboxes[a], self.bboxes[b]
        return not any(x[d][0] > y[d][1] or y[d][0] > x[d][1] for d in CHECK_ORDER)

    def run(self) -> None:
        self._effective_regions()
        self._redundant_earlier_rules()
        self._pairwise()

    def _effective_regions(self) -> None:
        for j, rj in enumerate(self.rules):
            if not rj.terminal:
                self.effective.append(None)
                continue
            pieces: list[Box] = [rj.box]
            fragmented = False  # too many pieces to follow; coverage of this rule is not analysed
            contributors: list[int] = []
            for i in range(j):
                ri = self.rules[i]
                if not ri.terminal or ri.opaque or not self.near(i, j):
                    continue
                nxt: list[Box] = []
                hit = False
                self.budget.spend(BOX_COST * len(pieces))
                for piece in pieces:
                    if piece.overlaps(ri.box):
                        hit = True
                        nxt.extend(piece.subtract(ri.box))
                    else:
                        nxt.append(piece)
                if hit:
                    contributors.append(i)
                pieces = nxt
                if not pieces:
                    break
                if len(pieces) > self.max_pieces:
                    self.skipped.append(f"{rj.rule_id}: too many fragments, coverage not analysed")
                    fragmented = True
                    break
            self.effective.append(None if fragmented else pieces)
            if not fragmented and not pieces and contributors:
                self._report_covered(j, contributors)

    def _report_covered(self, j: int, contributors: list[int]) -> None:
        rj = self.rules[j]
        self.dead.add(j)
        by = [self.rules[i] for i in contributors]
        verdicts = {r.verdict for r in by}
        ids = ", ".join(r.rule_id for r in by)
        kind: AnomalyKind = "redundancy" if verdicts == {rj.verdict} else "shadowing"
        if kind == "redundancy":
            detail = f"{rj.rule_id} never decides anything: earlier rule(s) {ids} already {rj.verdict} all it matches."
        elif rj.verdict in verdicts:
            detail = f"{rj.rule_id} is hidden by earlier rule(s) {ids}; some of them act differently from it."
        else:
            detail = f"{rj.rule_id} is never reached: earlier rule(s) {ids} take all it matches and do the opposite."
        rule_ids = [rj.rule_id, *(r.rule_id for r in by)]
        self._add(Anomaly(kind=kind, rule_ids=rule_ids, detail=detail, multi_rule=len(by) > 1))

    def _redundant_earlier_rules(self) -> None:
        """A rule is redundant when what it catches would end the same way without it."""
        for i, ri in enumerate(self.rules):
            region = self.effective[i]
            if not ri.terminal or not region or i in self.dead:
                continue
            handlers = self._handlers(i, ri, list(region))
            if handlers is None:
                continue
            ids = [ri.rule_id, *(self.rules[k].rule_id for k in handlers)]
            how = f"later rule(s) {', '.join(ids[1:])}" if handlers else f"the chain policy ({self.chain.policy})"
            self._add(
                Anomaly(
                    kind="redundancy",
                    rule_ids=ids,
                    detail=f"{ri.rule_id} can be removed: everything it catches is handled the same way by {how}.",
                    multi_rule=len(handlers) > 1,
                )
            )

    def _handlers(self, i: int, ri: FwRule, pending: list[Box]) -> list[int] | None:
        """Later rules that take over everything ``ri`` reaches, or ``None`` if the outcome could differ."""
        handlers: list[int] = []
        for k in range(i + 1, len(self.rules)):
            rk = self.rules[k]
            if not pending or k in self.dead or rk.action in ("log", "none") or not self.near(i, k):
                continue
            self.budget.spend(BOX_COST * len(pending))
            if not any(p.overlaps(rk.box) for p in pending):
                continue
            if rk.terminal and rk.verdict != ri.verdict:
                return None
            if not rk.terminal:
                return None  # a jump or return could end the packet either way
            if rk.opaque:
                continue
            handlers.append(k)
            pending = [q for p in pending for q in p.subtract(rk.box)]
            if len(pending) > self.max_pieces:
                return None
        if pending and POLICY_VERDICT.get(self.chain.policy or "") != ri.verdict:
            return None
        return handlers

    def _pairwise(self) -> None:
        for j, rj in enumerate(self.rules):
            if not rj.terminal or rj.opaque or j in self.dead or self.effective[j] is None:
                continue
            for i in range(j):
                ri, region = self.rules[i], self.effective[i]
                if not ri.terminal or ri.opaque or not region or ri.verdict == rj.verdict or not self.near(i, j):
                    continue
                self.budget.spend(BOX_COST * len(region))
                if not any(p.overlaps(rj.box) for p in region):
                    continue
                if ri.box.subset_of(rj.box):
                    kind, detail = (
                        "generalisation",
                        (
                            f"{rj.rule_id} is a broader rule placed after the more specific {ri.rule_id}, "
                            "and it does the opposite."
                        ),
                    )
                else:
                    kind, detail = (
                        "correlation",
                        (f"{ri.rule_id} and {rj.rule_id} overlap and disagree; the result depends on their order."),
                    )
                self._add(Anomaly(kind=kind, rule_ids=[rj.rule_id, ri.rule_id], detail=detail))

    def _add(self, anomaly: Anomaly) -> None:
        if len(self.anomalies) < self.max_anomalies:
            self.anomalies.append(anomaly)
        elif not any("anomaly limit" in s for s in self.skipped):
            self.skipped.append(f"{self.chain.table}/{self.chain.name}: anomaly limit {self.max_anomalies} reached")


class FirewallAnalyzer:
    """Runs the anomaly taxonomy over every chain of a ``FirewallPolicy``.

    ``max_work`` bounds the total number of box comparisons for one ``analyse`` call. When it
    runs out, the chain being analysed keeps the anomalies already proven, and it and every
    later chain are listed in ``skipped``; nothing raises and nothing hangs.
    """

    def __init__(
        self,
        max_rules_per_chain: int = 2000,
        max_pieces: int = 20000,
        max_anomalies: int = 2000,
        max_work: int = 12_000_000,
    ) -> None:
        self.max_rules_per_chain = max_rules_per_chain
        self.max_pieces = max_pieces
        self.max_anomalies = max_anomalies
        self.max_work = max_work

    def analyse(self, policy: FirewallPolicy) -> AnalysisResult:
        result = AnalysisResult()
        budget = WorkBudget(self.max_work)
        for chain in policy.chains.values():
            name = f"{chain.table}/{chain.name}"
            if len(chain.rules) > self.max_rules_per_chain:
                result.skipped.append(
                    f"{name}: {len(chain.rules)} rules is over the limit of "
                    f"{self.max_rules_per_chain}; anomaly analysis skipped"
                )
                continue
            if budget.spent:
                result.skipped.append(f"{name}: analysis work budget used up; anomaly analysis skipped")
                continue
            run = _ChainRun(chain, self.max_pieces, self.max_anomalies, budget)
            try:
                run.run()
            except _BudgetSpent:
                run.skipped.append(f"{name}: analysis work budget used up; anomaly analysis incomplete")
            result.anomalies.extend(run.anomalies)
            result.skipped.extend(run.skipped)
        return result
