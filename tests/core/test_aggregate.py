"""Stage A rules: how deterministic findings and provider answers become one ledger."""

from __future__ import annotations

import pytest

from gva.core.evidence import DeterministicReport, DetFinding, Fact
from gva.core.findings import (
    BlindAnalysis,
    Claim,
    Finding,
    Origin,
    ReconcileItem,
    Reconciliation,
    ReconciliationState,
    Severity,
    Stance,
    VerificationStatus,
)
from gva.llm.aggregate import Aggregator, ProviderOutcome

TOOL = "echo"


def report(
    subject: str = "10.0.0.1", severity: Severity = Severity.HIGH, rule: str = "ECHO-001"
) -> DeterministicReport:
    """One subject with two facts and one deterministic finding citing the first."""
    facts = [
        Fact(fact_id="port:443", kind="port", subject=subject, value="open", source="scan"),
        Fact(fact_id="banner:443", kind="banner", subject=subject, value="nginx/1.18.0", source="scan"),
    ]
    finding = DetFinding(
        rule_id=rule,
        rule_source="gva",
        rule_version="1",
        title="Outdated nginx banner",
        severity=severity,
        subject=subject,
        fact_refs=["port:443"],
        rule_confidence=0.9,
        cwe="CWE-1104",
    )
    return DeterministicReport(tool=TOOL, subject=subject, facts=facts, findings=[finding])


def claim(
    title: str = "Outdated nginx banner",
    subject: str = "10.0.0.1",
    severity: Severity = Severity.HIGH,
    refs: list[str] | None = None,
    confidence: float = 0.8,
) -> Claim:
    return Claim(
        reasoning="the banner shows an old version",
        subject=subject,
        title=title,
        evidence_refs=["banner:443"] if refs is None else refs,
        severity=severity,
        confidence=confidence,
    )


def item(
    stance: Stance,
    *,
    rule: str | None = "ECHO-001",
    subject: str | None = "10.0.0.1",
    cited: list[str] | None = None,
    the_claim: Claim | None = None,
    changed: bool = False,
) -> ReconcileItem:
    return ReconcileItem(
        reasoning=f"{stance} because of the evidence",
        target_rule_id=rule,
        target_subject=subject,
        cited_fact_ids=cited or [],
        claim=the_claim,
        changed_from_blind=changed,
        stance=stance,
    )


def outcome(provider: str, *items: ReconcileItem, blind: BlindAnalysis | None = None) -> ProviderOutcome:
    return ProviderOutcome(
        provider=provider,
        blind=blind,
        reconciliation=Reconciliation(reasoning="done", items=list(items)),
    )


def only_finding(findings: list[Finding]) -> Finding:
    assert len(findings) == 1
    return findings[0]


# --- deterministic findings -------------------------------------------------------------


def test_no_providers_gives_det_only() -> None:
    ledger = Aggregator("run-1").aggregate(TOOL, [report()], {}, {})
    finding = only_finding(ledger.findings)
    assert finding.state is ReconciliationState.DET_ONLY
    assert finding.origin is Origin.DETERMINISTIC
    assert finding.severity is Severity.HIGH
    assert finding.confidence.provider_agreement is None
    assert finding.confidence.rule == 0.9
    assert finding.llm_views == []
    assert ledger.run_id == "run-1"
    assert ledger.hypotheses == [] and ledger.errors == {}


def test_agree_gives_both_origin() -> None:
    views = {
        "openai": outcome("openai", item(Stance.AGREE, the_claim=claim(confidence=0.7))),
        "anthropic": outcome("anthropic"),
    }
    ledger = Aggregator("s").aggregate(TOOL, [report()], views, {})
    finding = only_finding(ledger.findings)
    assert finding.state is ReconciliationState.AGREE
    assert finding.origin is Origin.BOTH
    assert finding.confidence.provider_agreement == "1/2"
    assert finding.confidence.llm_verbalized == 0.7
    assert finding.title == "Outdated nginx banner"
    assert finding.needs_review is False
    # Silent providers still show up, with no stance.
    assert sorted(v.stance or "-" for v in finding.llm_views) == ["-", "AGREE"]


def test_dispute_high_severity_becomes_conflict() -> None:
    views = {"openai": outcome("openai", item(Stance.DISPUTE, cited=["banner:443"]))}
    finding = only_finding(Aggregator("s").aggregate(TOOL, [report(severity=Severity.HIGH)], views, {}).findings)
    assert finding.state is ReconciliationState.CONFLICT
    assert finding.needs_review is True
    assert finding.severity is Severity.HIGH  # never lowered


def test_dispute_critical_also_conflict_even_if_another_agrees() -> None:
    views = {
        "a": outcome("a", item(Stance.DISPUTE, cited=["banner:443"])),
        "b": outcome("b", item(Stance.AGREE)),
    }
    finding = only_finding(Aggregator("s").aggregate(TOOL, [report(severity=Severity.CRITICAL)], views, {}).findings)
    assert finding.state is ReconciliationState.CONFLICT
    assert finding.severity is Severity.CRITICAL


def test_dispute_low_severity_becomes_disputed() -> None:
    views = {"openai": outcome("openai", item(Stance.DISPUTE, cited=["banner:443"]))}
    finding = only_finding(Aggregator("s").aggregate(TOOL, [report(severity=Severity.MEDIUM)], views, {}).findings)
    assert finding.state is ReconciliationState.DET_DISPUTED
    assert finding.severity is Severity.MEDIUM
    assert finding.needs_review is False


@pytest.mark.parametrize(
    "cited",
    [[], ["nope"], ["banner:443", "nope"]],
    ids=["no-citation", "unknown-fact", "one-unknown"],
)
def test_dispute_without_valid_citation_is_ignored(cited: list[str]) -> None:
    """A dispute that does not cite real facts never moves the finding (defence in depth)."""
    views = {"openai": outcome("openai", item(Stance.DISPUTE, cited=cited))}
    finding = only_finding(Aggregator("s").aggregate(TOOL, [report()], views, {}).findings)
    assert finding.state is ReconciliationState.DET_ONLY
    assert finding.needs_review is False


def test_dispute_citing_a_fact_from_another_subject_is_ignored() -> None:
    reports = [report("10.0.0.1"), report("10.0.0.2")]
    extra = Fact(fact_id="only-here", kind="k", subject="10.0.0.2", value=1, source="s")
    reports[1] = reports[1].model_copy(update={"facts": [*reports[1].facts, extra]})
    views = {"a": outcome("a", item(Stance.DISPUTE, subject="10.0.0.1", cited=["only-here"]))}
    ledger = Aggregator("s").aggregate(TOOL, reports, views, {})
    assert [f.state for f in ledger.findings] == [ReconciliationState.DET_ONLY, ReconciliationState.DET_ONLY]


def test_stance_applies_only_to_its_subject() -> None:
    reports = [report("10.0.0.1"), report("10.0.0.2")]
    views = {"a": outcome("a", item(Stance.AGREE, subject="10.0.0.2"))}
    ledger = Aggregator("s").aggregate(TOOL, reports, views, {})
    states = {f.subject: f.state for f in ledger.findings}
    assert states == {"10.0.0.1": ReconciliationState.DET_ONLY, "10.0.0.2": ReconciliationState.AGREE}


def test_subject_match_ignores_case() -> None:
    views = {"a": outcome("a", item(Stance.AGREE, subject="WWW.Example.COM"))}
    ledger = Aggregator("s").aggregate(TOOL, [report("www.example.com")], views, {})
    assert ledger.findings[0].state is ReconciliationState.AGREE


def test_missing_target_subject_only_matches_an_unambiguous_rule() -> None:
    views = {"a": outcome("a", item(Stance.AGREE, subject=None))}
    single = Aggregator("s").aggregate(TOOL, [report("10.0.0.1")], views, {})
    assert single.findings[0].state is ReconciliationState.AGREE
    double = Aggregator("s").aggregate(TOOL, [report("10.0.0.1"), report("10.0.0.2")], views, {})
    assert {f.state for f in double.findings} == {ReconciliationState.DET_ONLY}


def test_refine_cannot_lower_severity() -> None:
    refine = item(Stance.REFINE, the_claim=claim(severity=Severity.INFO))
    views = {"a": outcome("a", refine)}
    key = Aggregator.claim_key("a", 0)
    verification = {key: VerificationStatus.VERIFIED}
    ledger = Aggregator("s").aggregate(TOOL, [report(severity=Severity.HIGH)], views, verification)
    finding = only_finding(ledger.findings)
    assert finding.state is ReconciliationState.AGREE
    assert finding.severity is Severity.HIGH


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (VerificationStatus.VERIFIED, Severity.MEDIUM),
        (VerificationStatus.UNVERIFIABLE, Severity.LOW),
        (VerificationStatus.REFUTED, Severity.LOW),
        (VerificationStatus.NOT_CHECKED, Severity.LOW),
        (None, Severity.LOW),
    ],
)
def test_refine_raises_one_band_only_when_verified(status: VerificationStatus | None, expected: Severity) -> None:
    refine = item(Stance.REFINE, the_claim=claim(severity=Severity.CRITICAL))
    verification = {} if status is None else {Aggregator.claim_key("a", 0): status}
    ledger = Aggregator("s").aggregate(TOOL, [report(severity=Severity.LOW)], {"a": outcome("a", refine)}, verification)
    finding = only_finding(ledger.findings)
    assert finding.severity is expected


def test_refine_never_goes_past_critical() -> None:
    refine = item(Stance.REFINE, the_claim=claim(severity=Severity.CRITICAL))
    verification = {Aggregator.claim_key("a", 0): VerificationStatus.VERIFIED}
    views = {"a": outcome("a", refine)}
    ledger = Aggregator("s").aggregate(TOOL, [report(severity=Severity.CRITICAL)], views, verification)
    finding = only_finding(ledger.findings)
    assert finding.severity is Severity.CRITICAL


def test_two_verified_refines_still_raise_one_band() -> None:
    views = {p: outcome(p, item(Stance.REFINE, the_claim=claim(severity=Severity.CRITICAL))) for p in ("a", "b")}
    verification = {Aggregator.claim_key(p, 0): VerificationStatus.VERIFIED for p in ("a", "b")}
    ledger = Aggregator("s").aggregate(TOOL, [report(severity=Severity.INFO)], views, verification)
    finding = only_finding(ledger.findings)
    assert finding.severity is Severity.LOW


# --- LLM-added claims ---------------------------------------------------------------------


def add(the_claim: Claim) -> ReconcileItem:
    return item(Stance.ADD, rule=None, subject=the_claim.subject, the_claim=the_claim)


def test_added_claim_verified_is_supported_and_capped_at_high() -> None:
    views = {"a": outcome("a", add(claim("Directory listing enabled", severity=Severity.CRITICAL)))}
    verification = {Aggregator.claim_key("a", 0): VerificationStatus.VERIFIED}
    ledger = Aggregator("s").aggregate(TOOL, [report()], views, verification)
    supported = [f for f in ledger.findings if f.state is ReconciliationState.LLM_ONLY_SUPPORTED]
    assert len(supported) == 1
    finding = supported[0]
    assert finding.severity is Severity.HIGH
    assert finding.origin is Origin.LLM
    assert finding.rule_id is None and finding.det_finding is None
    assert finding.verification is VerificationStatus.VERIFIED
    assert finding.fact_refs == ["banner:443"]
    assert finding.confidence.provider_agreement == "1/1"
    assert ledger.hypotheses == []


@pytest.mark.parametrize("status", [VerificationStatus.UNVERIFIABLE, VerificationStatus.NOT_CHECKED, None])
def test_added_claim_unverified_goes_to_hypotheses(status: VerificationStatus | None) -> None:
    views = {"a": outcome("a", add(claim("Directory listing enabled", severity=Severity.HIGH)))}
    verification = {} if status is None else {Aggregator.claim_key("a", 0): status}
    ledger = Aggregator("s").aggregate(TOOL, [report()], views, verification)
    assert len(ledger.findings) == 1  # only the deterministic one
    hypothesis = only_finding(ledger.hypotheses)
    assert hypothesis.state is ReconciliationState.LLM_ONLY_UNVERIFIED
    assert hypothesis.needs_review is True  # HIGH or worse goes to review
    assert hypothesis.origin is Origin.LLM


def test_low_unverified_hypothesis_needs_no_review() -> None:
    views = {"a": outcome("a", add(claim("Directory listing enabled", severity=Severity.LOW)))}
    hypothesis = only_finding(Aggregator("s").aggregate(TOOL, [report()], views, {}).hypotheses)
    assert hypothesis.needs_review is False


def test_refuted_claim_kept_as_hypothesis_with_status() -> None:
    views = {"a": outcome("a", add(claim("Directory listing enabled", severity=Severity.CRITICAL)))}
    verification = {Aggregator.claim_key("a", 0): VerificationStatus.REFUTED}
    ledger = Aggregator("s").aggregate(TOOL, [report()], views, verification)
    hypothesis = only_finding(ledger.hypotheses)
    assert hypothesis.verification is VerificationStatus.REFUTED
    assert hypothesis.state is ReconciliationState.LLM_ONLY_UNVERIFIED
    assert hypothesis.needs_review is False


def test_refuted_claim_lists_none_of_its_identifiers() -> None:
    views = {"a": outcome("a", add(claim("Vulnerable to CVE-2099-0001 (CWE-79)")))}
    verification = {Aggregator.claim_key("a", 0): VerificationStatus.REFUTED}
    hypothesis = only_finding(Aggregator("s").aggregate(TOOL, [report()], views, verification).hypotheses)
    assert hypothesis.cves == []
    assert hypothesis.cwe is None


def test_refine_without_matching_target_is_treated_as_an_addition() -> None:
    stray = item(Stance.REFINE, rule="NO-SUCH-RULE", the_claim=claim("Weak cipher order"))
    ledger = Aggregator("s").aggregate(TOOL, [report()], {"a": outcome("a", stray)}, {})
    assert ledger.findings[0].state is ReconciliationState.DET_ONLY
    assert only_finding(ledger.hypotheses).title == "Weak cipher order"


def test_similar_claims_cluster_with_k_of_n() -> None:
    views = {
        "a": outcome("a", add(claim("Directory listing enabled on web root", confidence=0.6))),
        "b": outcome("b", add(claim("directory listing enabled on web root!", confidence=0.8))),
        "c": outcome("c"),
    }
    verification = {Aggregator.claim_key("b", 0): VerificationStatus.VERIFIED}
    ledger = Aggregator("s").aggregate(TOOL, [report()], views, verification)
    supported = [f for f in ledger.findings if f.origin is Origin.LLM]
    assert len(supported) == 1
    assert supported[0].confidence.provider_agreement == "2/3"
    assert supported[0].confidence.llm_verbalized == pytest.approx(0.7)
    assert len(supported[0].llm_views) == 2
    assert ledger.hypotheses == []


def test_same_identifiers_cluster_even_with_different_titles() -> None:
    views = {
        "a": outcome("a", add(claim("Vulnerable to CVE-2021-23017"))),
        "b": outcome("b", add(claim("Resolver off-by-one (cve-2021-23017) in this nginx build"))),
    }
    ledger = Aggregator("s").aggregate(TOOL, [report()], views, {})
    hypothesis = only_finding(ledger.hypotheses)
    assert hypothesis.cves == ["CVE-2021-23017"]
    assert hypothesis.confidence.provider_agreement == "2/2"


def test_dissimilar_claims_stay_separate() -> None:
    views = {
        "a": outcome("a", add(claim("Directory listing enabled"))),
        "b": outcome("b", add(claim("Server header discloses version"))),
    }
    assert len(Aggregator("s").aggregate(TOOL, [report()], views, {}).hypotheses) == 2


def test_different_subjects_never_cluster() -> None:
    views = {
        "a": outcome("a", add(claim("Directory listing enabled", subject="10.0.0.1"))),
        "b": outcome("b", add(claim("Directory listing enabled", subject="10.0.0.2"))),
    }
    ledger = Aggregator("s").aggregate(TOOL, [report("10.0.0.1"), report("10.0.0.2")], views, {})
    assert sorted(h.subject for h in ledger.hypotheses) == ["10.0.0.1", "10.0.0.2"]


def test_verified_minority_claim_is_kept() -> None:
    views = {
        "a": outcome("a", add(claim("Directory listing enabled"))),
        "b": outcome("b"),
        "c": outcome("c"),
    }
    verification = {Aggregator.claim_key("a", 0): VerificationStatus.VERIFIED}
    ledger = Aggregator("s").aggregate(TOOL, [report()], views, verification)
    supported = [f for f in ledger.findings if f.state is ReconciliationState.LLM_ONLY_SUPPORTED]
    assert supported[0].confidence.provider_agreement == "1/3"


def test_empty_titles_do_not_divide_by_zero() -> None:
    views = {"a": outcome("a", add(claim("", refs=[]))), "b": outcome("b", add(claim("!!!", refs=[])))}
    ledger = Aggregator("s").aggregate(TOOL, [report()], views, {})
    assert len(ledger.hypotheses) == 2


# --- providers, labels and signals --------------------------------------------------------


def test_provider_labels_anonymised_and_shuffled() -> None:
    providers = ["anthropic", "gemini", "ollama", "openai"]
    views = {p: outcome(p, item(Stance.AGREE)) for p in providers}

    def labels(seed: str) -> list[str]:
        finding = Aggregator(seed).aggregate(TOOL, [report()], views, {}).findings[0]
        return [view.label for view in finding.llm_views]

    first = labels("seed-1")
    assert sorted(first) == ["model-A", "model-B", "model-C", "model-D"]
    assert labels("seed-1") == first  # same seed, same order
    dumped = Aggregator("seed-1").aggregate(TOOL, [report()], views, {}).model_dump_json()
    for name in providers:
        assert name not in dumped
    # Over many seeds the provider -> label mapping must change at least once. Each provider
    # gets its own justification so the mapping can be seen without the provider's name.
    marked = {
        p: outcome(p, item(Stance.AGREE).model_copy(update={"reasoning": f"note {i}"})) for i, p in enumerate(providers)
    }
    mappings = set()
    for n in range(20):
        ledger = Aggregator(f"seed-{n}").aggregate(TOOL, [report()], marked, {})
        mappings.add(tuple(sorted((v.label, v.justification) for v in ledger.findings[0].llm_views)))
    assert len(mappings) > 1


def test_input_order_does_not_change_labels() -> None:
    views = {p: outcome(p, item(Stance.AGREE)) for p in ("b", "a", "c")}
    reordered = {p: views[p] for p in ("c", "a", "b")}
    one = Aggregator("x").aggregate(TOOL, [report()], views, {}).model_dump()
    two = Aggregator("x").aggregate(TOOL, [report()], reordered, {}).model_dump()
    assert one == two


def test_many_providers_get_unique_labels() -> None:
    views = {f"p{n}": outcome(f"p{n}", item(Stance.AGREE)) for n in range(40)}
    finding = Aggregator("s").aggregate(TOOL, [report()], views, {}).findings[0]
    labels = [v.label for v in finding.llm_views]
    assert len(set(labels)) == 40
    assert finding.confidence.provider_agreement == "40/40"


def test_sycophancy_flag() -> None:
    views = {
        "a": outcome("a", item(Stance.AGREE, changed=True)),
        "b": outcome("b", item(Stance.AGREE, changed=True, cited=["banner:443"])),
        "c": outcome("c", item(Stance.AGREE, changed=False)),
    }
    finding = Aggregator("s").aggregate(TOOL, [report()], views, {}).findings[0]
    flags = sorted((v.changed_from_blind, bool(v.cited_fact_ids), v.possible_sycophancy) for v in finding.llm_views)
    assert flags == [(False, False, False), (True, False, True), (True, True, False)]


def test_blind_claimed_marks_providers_that_found_it_alone() -> None:
    blind = BlindAnalysis(reasoning="r", claims=[claim("nginx banner outdated", refs=["port:443"])])
    views = {
        "a": outcome("a", item(Stance.AGREE), blind=blind),
        "b": outcome("b", item(Stance.AGREE), blind=BlindAnalysis(reasoning="r", claims=[])),
    }
    finding = Aggregator("s").aggregate(TOOL, [report()], views, {}).findings[0]
    assert sorted(v.blind_claimed for v in finding.llm_views) == [False, True]


def test_failed_provider_recorded_and_not_counted() -> None:
    views = {
        "a": outcome("a", item(Stance.AGREE)),
        "b": ProviderOutcome(provider="b", error="ModelHTTPError: 429 too many requests"),
    }
    ledger = Aggregator("s").aggregate(TOOL, [report()], views, {})
    assert ledger.errors == {"b": "ModelHTTPError: 429 too many requests"}
    assert ledger.findings[0].confidence.provider_agreement == "1/1"
    assert len(ledger.findings[0].llm_views) == 1


def test_every_provider_failed_gives_det_only() -> None:
    views = {p: ProviderOutcome(provider=p, error="boom") for p in ("a", "b")}
    ledger = Aggregator("s").aggregate(TOOL, [report()], views, {})
    assert ledger.findings[0].state is ReconciliationState.DET_ONLY
    assert ledger.findings[0].confidence.provider_agreement is None
    assert set(ledger.errors) == {"a", "b"}


# --- fingerprints and absurd input ----------------------------------------------------------


def test_fingerprints_ignore_llm_wording() -> None:
    plain = Aggregator("s").aggregate(TOOL, [report()], {}, {}).findings[0]
    worded = (
        Aggregator("t")
        .aggregate(
            TOOL, [report()], {"a": outcome("a", item(Stance.REFINE, the_claim=claim("Totally different words")))}, {}
        )
        .findings[0]
    )
    assert plain.fingerprint == worded.fingerprint == plain.make_fingerprint(TOOL, "10.0.0.1", "ECHO-001")


def test_duplicate_rule_on_one_subject_gets_distinct_fingerprints() -> None:
    twice = report()
    again = twice.findings[0].model_copy(update={"fact_refs": ["banner:443"]})
    twice = twice.model_copy(update={"findings": [*twice.findings, again]})
    ledger = Aggregator("s").aggregate(TOOL, [twice], {}, {})
    assert len({f.fingerprint for f in ledger.findings}) == 2


def test_empty_reports_give_empty_ledger() -> None:
    ledger = Aggregator("s").aggregate(TOOL, [], {"a": outcome("a")}, {})
    assert ledger.findings == [] and ledger.hypotheses == [] and ledger.errors == {}


def test_report_without_findings_still_accepts_additions() -> None:
    bare = report().model_copy(update={"findings": []})
    views = {"a": outcome("a", add(claim("Directory listing enabled")))}
    ledger = Aggregator("s").aggregate(TOOL, [bare], views, {Aggregator.claim_key("a", 0): VerificationStatus.VERIFIED})
    assert [f.state for f in ledger.findings] == [ReconciliationState.LLM_ONLY_SUPPORTED]


def test_identifiers_extracted_from_claim_text() -> None:
    found = Aggregator.identifiers(
        claim("See cve-2024-1234 and CWE-79", refs=[]).model_copy(update={"remediation": "map to T1190 and T1059.001"})
    )
    assert found == {("cve", "CVE-2024-1234"), ("cwe", "CWE-79"), ("attack", "T1190"), ("attack", "T1059.001")}


def test_identifiers_drop_trailing_punctuation_and_stay_within_one_string() -> None:
    texts = ["Upgrade to cpe:2.3:a:f5:nginx:1.25.0:*:*:*:*:*:*:*.", "See CVE-2024-1234,", "CVE-", ""]
    found = Aggregator.identifiers_in(texts)
    # The validator reads "*" as Markdown, so a CPE's wildcard fields fall away along with the
    # full stop; the evidence side is read the same way, so the two spellings still match.
    assert found == {("cpe", "CPE:2.3:A:F5:NGINX:1.25.0"), ("cve", "CVE-2024-1234")}
    # Two strings are never read as one, so no identifier is stitched together across them.
    assert Aggregator.identifiers_in(["CVE-2024", "-1234"]) == frozenset()


def test_identifiers_read_loose_spellings_the_way_the_validator_does() -> None:
    found = Aggregator.identifiers_in(["see CVE 2021 41773 and cwe-079", "ＣＶＥ-2024-1234"])
    assert ("cve", "CVE-2021-41773") in found
    assert ("cwe", "CWE-79") in found
    assert ("cve", "CVE-2024-1234") in found
