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
a deterministic hash of the seed. ``possible_sycophancy`` is ``changed_from_blind and not cited_fact_ids``.

Owned by Foundation Task 9.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from statistics import fmean
from string import ascii_uppercase
from typing import TYPE_CHECKING, ClassVar, NamedTuple

from pydantic import BaseModel

from gva.core.findings import (
    BlindAnalysis,
    Confidence,
    Finding,
    Ledger,
    Origin,
    ProviderView,
    Reconciliation,
    ReconciliationState,
    Severity,
    Stance,
    VerificationStatus,
)
from gva.llm.validators import ClaimValidator

if TYPE_CHECKING:
    from collections.abc import Iterable

    from gva.core.evidence import DeterministicReport, DetFinding
    from gva.core.findings import Claim, ReconcileItem


class ProviderOutcome(BaseModel):
    """What one provider returned for one step. ``error`` is set when it failed."""

    provider: str
    blind: BlindAnalysis | None = None
    reconciliation: Reconciliation | None = None
    error: str | None = None


class _Entry(NamedTuple):
    """One reconcile item, remembered with the provider that wrote it and its position."""

    provider: str
    position: int
    item: ReconcileItem


class Aggregator:
    """Applies the stage A rules. ``seed`` makes label shuffling reproducible.

    The pipeline passes the run ID as the seed, and the ledger carries it as its ``run_id``.
    """

    # Two titles name the same issue when this share of their words overlaps.
    SIMILARITY = 0.6
    _WORD = re.compile(r"[a-z0-9]+")
    # When one provider says several things about a finding, its strongest stance is shown.
    _STANCE_RANK: ClassVar[dict[Stance, int]] = {Stance.DISPUTE: 0, Stance.REFINE: 1, Stance.AGREE: 2, Stance.ADD: 3}

    def __init__(self, seed: str) -> None:
        self.seed = seed

    @staticmethod
    def claim_key(provider: str, index: int) -> str:
        """The key stage V files a verdict under: item ``index`` of ``provider``'s reconciliation."""
        return f"{provider}#{index}"

    @staticmethod
    def subjects_of(report: DeterministicReport) -> frozenset[str]:
        """Every subject a claim about this observation may name, case-folded.

        That is the report's own subject and the narrower ones its facts and findings use: an
        nmap scan of ``10.0.0.5`` has facts about ``10.0.0.5:tcp/22``, and a claim about that
        port is a claim about this observation.
        """
        return frozenset(
            {
                report.subject.casefold(),
                *(fact.subject.casefold() for fact in report.facts),
                *(det.subject.casefold() for det in report.findings),
            }
        )

    @classmethod
    def identifiers(cls, claim: Claim) -> frozenset[tuple[str, str]]:
        """Every (kind, identifier) a claim names: CVE, CWE, CPE, ATT&CK and GHSA IDs."""
        return cls.identifiers_in((claim.subject, claim.title, claim.reasoning, claim.remediation))

    @classmethod
    def identifiers_in(cls, texts: Iterable[str]) -> frozenset[tuple[str, str]]:
        """Every (kind, identifier) in ``texts``, matched within one string at a time.

        Each string is read exactly the way the claim validator reads it, so one ID written
        two ways ("CVE 2021 41773", "cwe-079") counts once, in its canonical upper-case form,
        and the pipeline's check against the evidence and intel sees the same spelling.
        """
        found: set[tuple[str, str]] = set()
        for text in texts:
            if text:
                found |= ClaimValidator.identifiers_in(text)
        return frozenset(found)

    def labels(self, providers: Iterable[str]) -> dict[str, str]:
        """Provider key -> anonymous label, in a seeded shuffle that ignores the input order."""
        order = sorted(set(providers))
        # Not for security: the order only has to be reproducible per run and independent of the input.
        order.sort(key=lambda provider: hashlib.sha256(f"{self.seed}:{provider}".encode()).digest())
        return {provider: self._label(position) for position, provider in enumerate(order)}

    def aggregate(
        self,
        tool: str,
        reports: list[DeterministicReport],
        views: dict[str, ProviderOutcome],
        verification: dict[str, VerificationStatus],
    ) -> Ledger:
        """Build the ledger from deterministic reports, provider outcomes and claim verification results.

        ``views`` is keyed by provider key; ``verification`` by ``claim_key(provider, index)``,
        where ``index`` is the item's position in that provider's ``Reconciliation.items``.
        Providers are always walked in their shuffled label order, never in input order.
        """
        labels = self.labels(views)
        errors = {provider: error for provider in labels if (error := views[provider].error)}
        replies = {provider: reply for provider in labels if (reply := views[provider].reconciliation) is not None}
        entries = [
            _Entry(provider, index, item)
            for provider, reply in replies.items()
            for index, item in enumerate(reply.items)
        ]
        rule_counts = Counter(det.rule_id for report in reports for det in report.findings)
        seen_keys: Counter[tuple[str, str]] = Counter()

        findings: list[Finding] = []
        used: set[tuple[str, int]] = set()
        for report in reports:
            for det in report.findings:
                aimed = [e for e in entries if self._aims_at(e.item, det, rule_counts[det.rule_id] == 1)]
                used.update((e.provider, e.position) for e in aimed)
                fingerprint = self._fingerprint(tool, det.subject, det.rule_id, seen_keys)
                findings.append(self._det_finding(tool, report, det, fingerprint, aimed, labels, views, verification))

        # Additions, plus refinements whose target finding does not exist, are the model's own claims.
        added = [
            (entry, entry.item.claim)
            for entry in entries
            if entry.item.claim is not None
            and (
                entry.item.stance is Stance.ADD
                or (entry.item.stance is Stance.REFINE and (entry.provider, entry.position) not in used)
            )
        ]
        clusters: list[list[tuple[_Entry, Claim]]] = []
        for entry, claim in added:
            home = next((c for c in clusters if self._same_claim(c[0][1], claim)), None)
            if home is None:
                clusters.append([(entry, claim)])
            else:
                home.append((entry, claim))

        hypotheses: list[Finding] = []
        for cluster in clusters:
            finding = self._llm_finding(tool, cluster, reports, labels, views, len(replies), verification, seen_keys)
            target = findings if finding.state is ReconciliationState.LLM_ONLY_SUPPORTED else hypotheses
            target.append(finding)

        return Ledger(run_id=self.seed, findings=findings, hypotheses=hypotheses, errors=errors)

    def _det_finding(
        self,
        tool: str,
        report: DeterministicReport,
        det: DetFinding,
        fingerprint: str,
        aimed: list[_Entry],
        labels: dict[str, str],
        views: dict[str, ProviderOutcome],
        verification: dict[str, VerificationStatus],
    ) -> Finding:
        """Reconcile one deterministic finding with every stance the providers took on it."""
        facts = {fact.fact_id for fact in report.facts}
        # A dispute only counts when it cites facts that exist for this subject.
        disputes = [
            e
            for e in aimed
            if e.item.stance is Stance.DISPUTE and e.item.cited_fact_ids and set(e.item.cited_fact_ids) <= facts
        ]
        supports = [e for e in aimed if e.item.stance in (Stance.AGREE, Stance.REFINE)]
        if disputes:
            high = det.severity >= Severity.HIGH
            state = ReconciliationState.CONFLICT if high else ReconciliationState.DET_DISPUTED
            origin = Origin.DETERMINISTIC
        elif supports:
            state, origin = ReconciliationState.AGREE, Origin.BOTH
        else:
            state, origin = ReconciliationState.DET_ONLY, Origin.DETERMINISTIC

        # Severity never drops; a verified refinement may lift it by one band, once.
        raised = any(
            e.item.stance is Stance.REFINE
            and e.item.claim is not None
            and e.item.claim.severity > det.severity
            and verification.get(self.claim_key(e.provider, e.position)) is VerificationStatus.VERIFIED
            for e in supports
        )
        severity = Severity(min(det.severity + 1, Severity.CRITICAL)) if raised else det.severity

        claims = [e.item.claim for e in supports if e.item.claim is not None]
        answered = [provider for provider in labels if views[provider].reconciliation is not None]
        llm_views = []
        for provider in answered:
            mine = sorted((e.item for e in aimed if e.provider == provider), key=lambda i: self._STANCE_RANK[i.stance])
            claimed = self._blind_claimed(views[provider], det.subject, det.title, det.fact_refs)
            llm_views.append(self._view(labels[provider], claimed, mine[0] if mine else None))

        return Finding(
            fingerprint=fingerprint,
            tool=tool,
            subject=det.subject,
            title=det.title,
            severity=severity,
            state=state,
            origin=origin,
            rule_id=det.rule_id,
            fact_refs=list(det.fact_refs),
            evidence_refs=sorted({ref for claim in claims for ref in claim.evidence_refs}),
            det_finding=det,
            llm_views=llm_views,
            verification=VerificationStatus.VERIFIED if raised else VerificationStatus.NOT_CHECKED,
            confidence=Confidence(
                rule=det.rule_confidence,
                llm_verbalized=fmean(c.confidence for c in claims) if claims else None,
                provider_agreement=f"{len({e.provider for e in supports})}/{len(answered)}" if answered else None,
                self_consistency=None,
            ),
            needs_review=state is ReconciliationState.CONFLICT,
            summary=det.description or det.title,
            cwe=det.cwe,
            cves=list(det.cves),
        )

    def _llm_finding(
        self,
        tool: str,
        cluster: list[tuple[_Entry, Claim]],
        reports: list[DeterministicReport],
        labels: dict[str, str],
        views: dict[str, ProviderOutcome],
        answered: int,
        verification: dict[str, VerificationStatus],
        seen_keys: Counter[tuple[str, str]],
    ) -> Finding:
        """Turn one cluster of model-added claims into a supported finding or a hypothesis."""
        statuses = [
            verification.get(self.claim_key(entry.provider, entry.position), VerificationStatus.NOT_CHECKED)
            for entry, _ in cluster
        ]
        lead = cluster[0][1]
        if VerificationStatus.VERIFIED in statuses:
            # A verified minority claim is kept: one deterministic confirmation outweighs any vote.
            status = VerificationStatus.VERIFIED
            lead = cluster[statuses.index(status)][1]
        elif all(s is VerificationStatus.REFUTED for s in statuses):
            status = VerificationStatus.REFUTED
        elif VerificationStatus.UNVERIFIABLE in statuses:
            status = VerificationStatus.UNVERIFIABLE
        else:
            status = VerificationStatus.NOT_CHECKED

        severity = max(claim.severity for _, claim in cluster)
        if status is VerificationStatus.VERIFIED:
            state = ReconciliationState.LLM_ONLY_SUPPORTED
            severity = min(severity, Severity.HIGH)
            needs_review = False
        else:
            state = ReconciliationState.LLM_ONLY_UNVERIFIED
            needs_review = status is not VerificationStatus.REFUTED and severity >= Severity.HIGH

        refs = sorted({ref for _, claim in cluster for ref in claim.evidence_refs})
        facts = {
            fact.fact_id
            for report in reports
            if lead.subject.casefold() in self.subjects_of(report)
            for fact in report.facts
        }
        found = self.identifiers(lead)
        # The fingerprint key avoids model wording where it can: identifiers, then cited evidence.
        names = sorted(value for _, value in found) or refs or sorted(set(self._WORD.findall(lead.title.lower())))
        # A refuted claim's identifiers are not vouched for, so they are not listed as its CWE or CVEs.
        listed: frozenset[tuple[str, str]] = frozenset() if status is VerificationStatus.REFUTED else found
        cwes = sorted(value for kind, value in listed if kind == "cwe")

        return Finding(
            fingerprint=self._fingerprint(tool, lead.subject, "llm:" + ",".join(names), seen_keys),
            tool=tool,
            subject=lead.subject,
            title=lead.title,
            severity=severity,
            state=state,
            origin=Origin.LLM,
            rule_id=None,
            fact_refs=[ref for ref in refs if ref in facts],
            evidence_refs=refs,
            det_finding=None,
            llm_views=[
                self._view(
                    labels[entry.provider],
                    self._blind_claimed(views[entry.provider], claim.subject, claim.title, claim.evidence_refs),
                    entry.item,
                )
                for entry, claim in cluster
            ],
            verification=status,
            confidence=Confidence(
                rule=None,
                llm_verbalized=fmean(claim.confidence for _, claim in cluster),
                provider_agreement=f"{len({entry.provider for entry, _ in cluster})}/{answered}",
                self_consistency=None,
            ),
            needs_review=needs_review,
            summary=lead.reasoning,
            cwe=cwes[0] if cwes else None,
            cves=sorted(value for kind, value in listed if kind == "cve"),
        )

    @staticmethod
    def _aims_at(item: ReconcileItem, det: DetFinding, unique_rule: bool) -> bool:
        """True when a reconcile item is about this deterministic finding.

        An item that names no subject only counts when the rule fired once, so one verdict is
        never spread over several hosts.
        """
        if item.target_rule_id != det.rule_id or item.stance is Stance.ADD:
            return False
        if item.target_subject is None:
            return unique_rule
        return item.target_subject.casefold() == det.subject.casefold()

    def _same_claim(self, first: Claim, second: Claim) -> bool:
        """Two added claims are one issue: same subject and similar titles or the same identifiers."""
        if first.subject.casefold() != second.subject.casefold():
            return False
        ids = self.identifiers(first)
        return self._similar(first.title, second.title) or (bool(ids) and ids == self.identifiers(second))

    def _similar(self, first: str, second: str) -> bool:
        """Jaccard similarity of the lowercase title words, against ``SIMILARITY``."""
        words_a = set(self._WORD.findall(first.lower()))
        words_b = set(self._WORD.findall(second.lower()))
        union = words_a | words_b
        return bool(union) and len(words_a & words_b) / len(union) >= self.SIMILARITY

    def _blind_claimed(self, outcome: ProviderOutcome, subject: str, title: str, refs: Iterable[str]) -> bool:
        """Did this provider raise the issue on its own, before it saw any verdict?"""
        if outcome.blind is None:
            return False
        wanted = set(refs)
        return any(
            claim.subject.casefold() == subject.casefold()
            and (self._similar(claim.title, title) or bool(wanted & set(claim.evidence_refs)))
            for claim in outcome.blind.claims
        )

    @staticmethod
    def _view(label: str, blind_claimed: bool, item: ReconcileItem | None) -> ProviderView:
        """One provider's side of a finding; ``item`` is None when it said nothing about it."""
        if item is None:
            return ProviderView(
                label=label,
                blind_claimed=blind_claimed,
                stance=None,
                changed_from_blind=False,
                justification="",
                cited_fact_ids=[],
                possible_sycophancy=False,
            )
        return ProviderView(
            label=label,
            blind_claimed=blind_claimed,
            stance=item.stance,
            changed_from_blind=item.changed_from_blind,
            justification=item.reasoning,
            cited_fact_ids=list(item.cited_fact_ids),
            # Changing its mind without citing a new fact is how a seeded model rubber-stamps.
            possible_sycophancy=item.changed_from_blind and not item.cited_fact_ids,
        )

    @staticmethod
    def _fingerprint(tool: str, subject: str, key: str, seen: Counter[tuple[str, str]]) -> str:
        """Stable fingerprint; a repeat of the same key on the same subject gets ``#2``, ``#3``..."""
        seen[(subject.casefold(), key)] += 1
        count = seen[(subject.casefold(), key)]
        return Finding.make_fingerprint(tool, subject, key if count == 1 else f"{key}#{count}")

    @staticmethod
    def _label(position: int) -> str:
        """``model-A`` .. ``model-Z``, then ``model-AA`` and on, like spreadsheet columns."""
        name = ""
        position += 1
        while position:
            position, rest = divmod(position - 1, 26)
            name = ascii_uppercase[rest] + name
        return f"model-{name}"
