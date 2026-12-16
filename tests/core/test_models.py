"""Tests for the evidence, claim and finding models."""

import time
from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from gva.core.evidence import DeterministicReport, DetFinding, EvidencePack, Fact
from gva.core.findings import (
    BlindAnalysis,
    Claim,
    Confidence,
    Finding,
    FindingSet,
    Ledger,
    Origin,
    ProviderView,
    ReconcileItem,
    Reconciliation,
    ReconciliationState,
    Severity,
    Stance,
    VerificationStatus,
)
from gva.core.results import Diff, RunResult


def make_fact(fact_id: str = "f1", **extra: Any) -> Fact:
    return Fact(fact_id=fact_id, kind="port", subject="host", value=22, source="nmap", **extra)


def make_det(fact_refs: list[str], **extra: Any) -> DetFinding:
    base: dict[str, Any] = {
        "rule_id": "R1",
        "rule_source": "builtin",
        "rule_version": "1",
        "title": "Open SSH",
        "severity": Severity.LOW,
        "subject": "host",
        "fact_refs": fact_refs,
        "rule_confidence": 0.9,
    }
    base.update(extra)
    return DetFinding(**base)


def make_finding(
    state: ReconciliationState = ReconciliationState.AGREE,
    severity: Severity = Severity.HIGH,
    key: str = "k",
) -> Finding:
    return Finding(
        fingerprint=Finding.make_fingerprint("nmap", "host", key),
        tool="nmap",
        subject="host",
        title="t",
        severity=severity,
        state=state,
        origin=Origin.BOTH,
        rule_id=None,
        fact_refs=[],
        evidence_refs=[],
        det_finding=None,
        llm_views=[],
        verification=VerificationStatus.NOT_CHECKED,
        confidence=Confidence(rule=None, llm_verbalized=None, provider_agreement=None, self_consistency=None),
        needs_review=False,
        summary="",
        cwe=None,
        cves=[],
    )


# --- LLM output schema shape -------------------------------------------------


@pytest.mark.parametrize("model", [Claim, BlindAnalysis, ReconcileItem, Reconciliation])
def test_llm_models_put_reasoning_first(model: type[BaseModel]) -> None:
    assert next(iter(model.model_json_schema()["properties"])) == "reasoning"


def test_verdict_fields_come_after_evidence_refs() -> None:
    claim_keys = list(Claim.model_json_schema()["properties"])
    for verdict in ("severity", "confidence"):
        assert claim_keys.index(verdict) > claim_keys.index("evidence_refs")
    item_keys = list(ReconcileItem.model_json_schema()["properties"])
    assert item_keys.index("stance") > item_keys.index("cited_fact_ids")
    assert item_keys[-1] == "stance"


# --- Severity ----------------------------------------------------------------


def test_severity_parse_and_ssvc() -> None:
    assert Severity.parse("high") is Severity.HIGH
    assert Severity.parse("  CrItIcAl ") is Severity.CRITICAL
    assert Severity.from_ssvc("Act") is Severity.CRITICAL
    assert Severity.from_ssvc("attend") is Severity.HIGH
    assert Severity.from_ssvc("Track*") is Severity.MEDIUM
    assert Severity.from_ssvc("Track") is Severity.LOW
    assert Severity.INFO < Severity.LOW < Severity.CRITICAL


@pytest.mark.parametrize("bad", ["", "severe", "5", "Track**", "high\x00"])
def test_severity_rejects_unknown_names(bad: str) -> None:
    with pytest.raises(ValueError):
        Severity.parse(bad)
    with pytest.raises(ValueError):
        Severity.from_ssvc(bad)


# --- Fingerprint -------------------------------------------------------------


def test_fingerprint_ignores_title_and_case_of_subject() -> None:
    a = Finding.make_fingerprint("dns", "Example.COM", "spf")
    assert a == Finding.make_fingerprint("dns", "example.com", "spf")
    assert len(a) == 16 and int(a, 16) >= 0
    assert a != Finding.make_fingerprint("dns", "example.com", "dmarc")
    assert a != Finding.make_fingerprint("geo", "example.com", "spf")


def test_fingerprint_separator_prevents_field_blending() -> None:
    assert Finding.make_fingerprint("a", "bc", "d") != Finding.make_fingerprint("ab", "c", "d")


# --- Deterministic report ----------------------------------------------------


def test_report_accepts_valid_refs_and_looks_up_facts() -> None:
    report = DeterministicReport(
        tool="nmap", subject="host", facts=[make_fact("f1"), make_fact("f2")], findings=[make_det(["f1", "f2"])]
    )
    assert report.fact("f2").fact_id == "f2"
    with pytest.raises(KeyError):
        report.fact("nope")


def test_report_rejects_dangling_fact_refs() -> None:
    with pytest.raises(ValidationError, match="ghost"):
        DeterministicReport(tool="t", subject="s", facts=[make_fact("f1")], findings=[make_det(["f1", "ghost"])])


def test_report_rejects_duplicate_fact_ids() -> None:
    with pytest.raises(ValidationError, match="f1"):
        DeterministicReport(tool="t", subject="s", facts=[make_fact("f1"), make_fact("f1")], findings=[])


def test_empty_report_is_valid() -> None:
    report = DeterministicReport(tool="t", subject="s", facts=[], findings=[])
    assert report.warnings == [] and report.checks_skipped == []


def test_fact_accepts_nested_json_and_rejects_non_json() -> None:
    assert make_fact(raw_span="x").raw_span == "x"
    Fact(fact_id="a", kind="k", subject="s", value={"a": [1, None, {"b": 2.5}]}, source="x")
    with pytest.raises(ValidationError):
        Fact(fact_id="a", kind="k", subject="s", value=object(), source="x")


def test_det_finding_rejects_out_of_range_confidence() -> None:
    for bad in (1.01, -0.01, float("nan")):
        with pytest.raises(ValidationError):
            make_det([], rule_confidence=bad)


# --- Evidence pack -----------------------------------------------------------


def test_pseudonyms_excluded_from_dump() -> None:
    pack = EvidencePack(
        tool="t", subject="s", facts=[], spans={"s1": "text"}, pseudonyms={"HOST_1": "secret.example"}, instructions="i"
    )
    assert "pseudonyms" not in pack.model_dump()
    assert "secret.example" not in pack.model_dump_json()
    assert pack.pseudonyms["HOST_1"] == "secret.example"


# --- Confidence --------------------------------------------------------------


@pytest.mark.parametrize("field", ["rule", "llm_verbalized", "self_consistency", "calibrated"])
@pytest.mark.parametrize("bad", [1.5, -0.1])
def test_confidence_bounds(field: str, bad: float) -> None:
    values: dict[str, Any] = {
        "rule": None,
        "llm_verbalized": None,
        "provider_agreement": None,
        "self_consistency": None,
    }
    values[field] = bad
    with pytest.raises(ValidationError):
        Confidence(**values)


def test_confidence_edges_and_claim_bounds() -> None:
    Confidence(rule=0.0, llm_verbalized=1.0, provider_agreement="2/3", self_consistency=None)
    for bad in (1.5, -0.1):
        with pytest.raises(ValidationError):
            Claim(reasoning="r", subject="s", title="t", evidence_refs=[], severity=Severity.LOW, confidence=bad)


# --- Gating ------------------------------------------------------------------


def test_gating_states() -> None:
    gating = {
        ReconciliationState.AGREE,
        ReconciliationState.DET_ONLY,
        ReconciliationState.DET_DISPUTED,
        ReconciliationState.LLM_ONLY_SUPPORTED,
    }
    for state in ReconciliationState:
        assert state.gates is (state in gating)

    findings = [make_finding(state, Severity.HIGH, key=state.value) for state in ReconciliationState]
    low = make_finding(ReconciliationState.AGREE, Severity.LOW, key="low")
    hypo = make_finding(ReconciliationState.AGREE, Severity.CRITICAL, key="hypo")
    ledger = Ledger(run_id="r", findings=[*findings, low], hypotheses=[hypo], errors={})

    got = {f.state for f in ledger.gating(Severity.HIGH)}
    assert got == gating
    assert hypo not in ledger.gating(Severity.INFO, include_conflict=True)
    with_conflict = ledger.gating(Severity.HIGH, include_conflict=True)
    assert ReconciliationState.CONFLICT in {f.state for f in with_conflict}
    assert ReconciliationState.LLM_ONLY_UNVERIFIED not in {f.state for f in with_conflict}
    assert low in ledger.gating(Severity.LOW) and low not in ledger.gating(Severity.MEDIUM)
    assert ledger.gating(Severity.CRITICAL) == []


def test_empty_ledger_gates_nothing() -> None:
    assert Ledger(run_id="r", findings=[], hypotheses=[], errors={}).gating(Severity.INFO) == []


# --- Round trips -------------------------------------------------------------


def test_finding_round_trips_with_views() -> None:
    finding = make_finding()
    finding.llm_views.append(
        ProviderView(
            label="model-A",
            blind_claimed=True,
            stance=Stance.AGREE,
            changed_from_blind=False,
            justification="j",
            cited_fact_ids=["f1"],
            possible_sycophancy=False,
        )
    )
    assert Finding.model_validate_json(finding.model_dump_json()) == finding
    assert FindingSet.model_validate_json(FindingSet(findings=[finding]).model_dump_json()).findings == [finding]


def test_run_result_and_diff_round_trip() -> None:
    finding = make_finding()
    now = datetime.now(UTC)
    result = RunResult(
        run_id="r1",
        kind="tool",
        name="nmap",
        started=now,
        finished=now,
        ledger=Ledger(run_id="r1", findings=[finding], hypotheses=[], errors={}),
        reports=[DeterministicReport(tool="nmap", subject="host", facts=[make_fact()], findings=[make_det(["f1"])])],
        errors={"llm": "boom"},
    )
    assert RunResult.model_validate_json(result.model_dump_json()) == result
    diff = Diff(new=[finding], unchanged=[], resolved=[make_finding(key="old")])
    assert Diff.model_validate_json(diff.model_dump_json()) == diff


def test_run_result_rejects_unknown_kind() -> None:
    with pytest.raises(ValidationError):
        RunResult(
            run_id="r",
            kind="other",  # type: ignore[arg-type]
            name="n",
            started=datetime.now(UTC),
            finished=datetime.now(UTC),
            ledger=Ledger(run_id="r", findings=[], hypotheses=[], errors={}),
            reports=[],
            errors={},
        )


# --- Hostile size and LLM output strictness ----------------------------------


def test_large_report_validates_quickly() -> None:
    facts = [make_fact(f"f{i}") for i in range(100_000)]
    started = time.perf_counter()
    DeterministicReport(tool="t", subject="s", facts=facts, findings=[make_det(["f0", "f99999"])])
    assert time.perf_counter() - started < 5


def test_large_report_with_one_duplicate_is_rejected() -> None:
    facts = [make_fact(f"f{i}") for i in range(100_000)]
    facts.append(make_fact("f500"))
    with pytest.raises(ValidationError, match="f500"):
        DeterministicReport(tool="t", subject="s", facts=facts, findings=[])


def make_claim_data(**extra: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "reasoning": "r",
        "subject": "s",
        "title": "t",
        "evidence_refs": ["f1"],
        "severity": "high",
        "confidence": 0.5,
    }
    data.update(extra)
    return data


@pytest.mark.parametrize("given", ["HIGH", "high", " High ", 3, Severity.HIGH])
def test_claim_severity_accepts_names_and_ints(given: Any) -> None:
    assert Claim.model_validate(make_claim_data(severity=given)).severity is Severity.HIGH


@pytest.mark.parametrize("bad", [9, -1, "CATASTROPHIC", "", None, 3.5, ["high"]])
def test_claim_severity_rejects_bad_values(bad: Any) -> None:
    with pytest.raises(ValidationError):
        Claim.model_validate(make_claim_data(severity=bad))


def test_claim_rejects_missing_severity() -> None:
    data = make_claim_data()
    del data["severity"]
    with pytest.raises(ValidationError):
        Claim.model_validate(data)


def test_llm_models_reject_extra_keys() -> None:
    claim = make_claim_data()
    with pytest.raises(ValidationError):
        Claim.model_validate(make_claim_data(invented="x"))
    with pytest.raises(ValidationError):
        BlindAnalysis.model_validate({"reasoning": "r", "claims": [claim], "extra": 1})
    item = {
        "reasoning": "r",
        "target_rule_id": None,
        "target_subject": None,
        "cited_fact_ids": [],
        "claim": None,
        "changed_from_blind": False,
        "stance": "AGREE",
    }
    with pytest.raises(ValidationError):
        ReconcileItem.model_validate({**item, "extra": 1})
    with pytest.raises(ValidationError):
        Reconciliation.model_validate({"reasoning": "r", "items": [item], "extra": 1})
    with pytest.raises(ValidationError):
        BlindAnalysis.model_validate({"reasoning": "r", "claims": [make_claim_data(invented="x")]})


def test_llm_models_round_trip_through_json() -> None:
    claim = Claim.model_validate(make_claim_data())
    blind = BlindAnalysis(reasoning="r", claims=[claim])
    item = ReconcileItem(
        reasoning="r",
        target_rule_id="R1",
        target_subject="host",
        cited_fact_ids=["f1"],
        claim=claim,
        changed_from_blind=True,
        stance=Stance.REFINE,
    )
    rec = Reconciliation(reasoning="r", items=[item])
    for model in (blind, item, rec):
        assert type(model).model_validate_json(model.model_dump_json()) == model
        assert next(iter(type(model).model_json_schema()["properties"])) == "reasoning"
