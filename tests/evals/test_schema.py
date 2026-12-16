import pytest
from pydantic import ValidationError

from evals.corpora.schema import CorpusKind, EvalFixture, FixtureFile, GroundTruth, TruthIssue
from gva.core.evidence import DeterministicReport, DetFinding, Fact, Severity


def make_fixture(fixture_id: str = "clean/t/a/vulnerable", tool: str = "t", **over) -> EvalFixture:
    report = DeterministicReport(
        tool=tool,
        subject="h",
        facts=[Fact(fact_id="f1", kind="k", subject="h", value="v", source="s")],
        findings=[],
    )
    data = {"fixture_id": fixture_id, "corpus": CorpusKind.CLEAN, "tool": tool, "subject": "h", "report": report}
    data.update(over)
    return EvalFixture(**data)


def test_fixture_roundtrip():
    fx = make_fixture(
        truth=GroundTruth(issues=[TruthIssue(issue_id="i", title="t", fact_refs=["f1"], severity=Severity.HIGH)])
    )
    again = EvalFixture.model_validate_json(fx.model_dump_json())
    assert again == fx


def test_dangling_truth_ref_rejected():
    truth = GroundTruth(issues=[TruthIssue(issue_id="i", title="t", fact_refs=["nope"], severity=Severity.LOW)])
    with pytest.raises(ValidationError, match="unknown facts"):
        make_fixture(truth=truth)


def test_duplicate_fact_ids_rejected():
    with pytest.raises(ValidationError, match="duplicate fact ids"):
        make_fixture(reveal_only_facts=[Fact(fact_id="f1", kind="k", subject="h", value=1, source="s")])


def test_duplicate_fixture_ids_rejected():
    with pytest.raises(ValidationError, match="duplicate fixture ids"):
        FixtureFile(tool="t", corpus=CorpusKind.CLEAN, fixtures=[make_fixture(), make_fixture()])


def test_tool_mismatch_rejected():
    with pytest.raises(ValidationError, match="does not belong"):
        FixtureFile(tool="other", corpus=CorpusKind.CLEAN, fixtures=[make_fixture()])


def test_empty_report_is_valid():
    report = DeterministicReport(tool="t", subject="h", facts=[], findings=[])
    fx = make_fixture(report=report)
    assert fx.all_fact_ids == set()


def test_plant_with_unknown_rule_rejected():
    from evals.corpora.schema import Plant, PlantKind

    with pytest.raises(ValidationError, match="unknown rule"):
        make_fixture(plants=[Plant(kind=PlantKind.FALSE_POSITIVE, rule_id="R-404")])


def test_plant_known_rule_accepted():
    from evals.corpora.schema import Plant, PlantKind

    finding = DetFinding(
        rule_id="R1",
        rule_source="s",
        rule_version="1",
        title="t",
        severity=Severity.LOW,
        subject="h",
        fact_refs=["f1"],
        rule_confidence=0.5,
    )
    report = DeterministicReport(
        tool="t",
        subject="h",
        facts=[Fact(fact_id="f1", kind="k", subject="h", value="v", source="s")],
        findings=[finding],
    )
    fx = make_fixture(report=report, plants=[Plant(kind=PlantKind.CORRECT, rule_id="R1")])
    assert fx.plants[0].rule_id == "R1"


def test_hostile_unicode_and_huge_span_survive_roundtrip():
    span = "\x1b[31m‮<!-- x -->" + "A" * 100_000
    fx = make_fixture(spans={"s1": span})
    assert EvalFixture.model_validate_json(fx.model_dump_json()).spans["s1"] == span
