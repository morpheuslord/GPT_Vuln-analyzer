"""CVSS 4.0 scoring and the version dispatcher."""

import json
from importlib.resources import files
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from gva.intel.cvss import Cvss4Calculator, CvssScorer, CvssVector

BASE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
scorer = CvssScorer()


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        (BASE, 9.3),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0),
        # Worked by hand from the published algorithm (macrovector 102201 = 5.3, interpolated down).
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", 5.1),
    ],
)
def test_known_base_scores(vector: str, expected: float) -> None:
    result = scorer.score(vector)
    assert result.base == expected and result.version == "4.0"
    assert result.temporal is None and result.environmental is None


def test_lookup_table_is_complete_and_shaped() -> None:
    raw = json.loads(files("gva.intel").joinpath("data/cvss4_lookup.json").read_text(encoding="utf-8"))
    table = raw["table"]
    assert len(table) == 270
    assert all(len(k) == 6 and 0.0 <= v <= 10.0 for k, v in table.items())


def test_threat_metric_lowers_or_keeps_the_score() -> None:
    base = scorer.score(BASE).base
    proof = scorer.score(BASE + "/E:P")
    unreported = scorer.score(BASE + "/E:U")
    assert proof.temporal is not None and unreported.temporal is not None
    assert unreported.temporal <= proof.temporal <= base
    assert proof.base == base


def test_environmental_modified_impact_lowers_score() -> None:
    result = scorer.score(BASE + "/MVC:N/MVI:N/MVA:N")
    assert result.environmental is not None and result.environmental < result.base


def test_modified_all_none_impact_is_zero() -> None:
    result = scorer.score(BASE + "/MVC:N/MVI:N/MVA:N/MSC:N/MSI:N/MSA:N")
    assert result.environmental == 0.0


def test_supplemental_metrics_do_not_change_scores() -> None:
    plain = scorer.score(BASE)
    extra = scorer.score(BASE + "/S:P/AU:Y/R:I/V:C/RE:H/U:Red")
    assert extra.base == plain.base and extra.environmental is None


def test_safety_modified_subsequent_impact_changes_macrovector() -> None:
    calc = Cvss4Calculator()
    vector = CvssVector.parse(BASE + "/MSI:S")
    assert calc.macrovector(vector.metrics)[3] == 0


def test_unknown_metric_rejected() -> None:
    with pytest.raises(ValueError):
        scorer.score(BASE + "/ZZ:1")


def test_missing_mandatory_metric_rejected() -> None:
    with pytest.raises(ValueError, match="missing"):
        scorer.score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N")


def test_v3_value_in_v4_vector_rejected() -> None:
    with pytest.raises(ValueError):
        scorer.score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:R/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")


def test_scorer_dispatches_by_version() -> None:
    assert scorer.score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").version == "3.1"
    assert scorer.score(BASE).version == "4.0"
    with pytest.raises(ValueError):
        scorer.score("")


def test_fixture_v40_vector_scores_to_nvd_value() -> None:
    page = json.loads((Path(__file__).parent.parent / "fixtures" / "intel" / "nvd_page1.json").read_text())
    data = page["vulnerabilities"][1]["cve"]["metrics"]["cvssMetricV40"][0]["cvssData"]
    assert scorer.score(data["vectorString"]).base == data["baseScore"]


@settings(max_examples=60, deadline=None)
@given(
    av=st.sampled_from("NALP"),
    pr=st.sampled_from("NLH"),
    ui=st.sampled_from("NPA"),
    ac=st.sampled_from("LH"),
    at=st.sampled_from("NP"),
    sc=st.sampled_from("HLN"),
    impact=st.lists(st.sampled_from("HLN"), min_size=3, max_size=3),
)
def test_scores_stay_in_range_for_any_valid_vector(av, pr, ui, ac, at, sc, impact) -> None:  # type: ignore[no-untyped-def] # noqa: E501
    def vec(vc: str) -> str:
        return (
            f"CVSS:4.0/AV:{av}/AC:{ac}/AT:{at}/PR:{pr}/UI:{ui}/VC:{vc}/VI:{impact[1]}/VA:{impact[2]}"
            f"/SC:{sc}/SI:N/SA:N"
        )

    for vc in "HLN":
        result = scorer.score(vec(vc)).base
        assert 0.0 <= result <= 10.0 and result == round(result, 1)
