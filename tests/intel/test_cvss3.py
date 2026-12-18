"""CVSS 3.0/3.1 vector parsing and scoring."""

import json
from pathlib import Path

import pytest

from gva.intel.cvss import Cvss3Calculator, CvssVector, severity_for

FIX = Path(__file__).parent.parent / "fixtures" / "intel"
calc = Cvss3Calculator()


def score(text: str):  # type: ignore[no-untyped-def]
    return calc.score(CvssVector.parse(text))


@pytest.mark.parametrize(
    ("vector", "base", "severity"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"),
        ("CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8, "high"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "none"),
        ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6, "low"),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"),
    ],
)
def test_known_base_scores(vector: str, base: float, severity: str) -> None:
    result = score(vector)
    assert result.base == base and result.severity == severity
    assert result.temporal is None and result.environmental is None


def test_scope_changed_privileges_use_the_higher_weight() -> None:
    changed = score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H").base
    unchanged = score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H").base
    assert (unchanged, changed) == (8.8, 9.9)


def test_temporal_score() -> None:
    result = score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C")
    assert result.base == 9.8 and result.temporal == 8.8


def test_environmental_scores() -> None:
    same = score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:H/IR:H/AR:H")
    assert same.environmental == 9.8
    physical = score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:P")
    assert physical.environmental == 6.8
    no_impact = score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MC:N/MI:N/MA:N")
    assert no_impact.environmental == 0.0


def test_roundup_float_edge() -> None:
    assert Cvss3Calculator.roundup(4.000000000000001, "3.1") == 4.0
    assert Cvss3Calculator.roundup(4.02, "3.1") == 4.1
    assert Cvss3Calculator.roundup(4.02, "3.0") == 4.1


def test_severity_bands() -> None:
    assert [severity_for(s) for s in (0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10)] == [
        "none",
        "low",
        "low",
        "medium",
        "medium",
        "high",
        "high",
        "critical",
        "critical",
    ]


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "CVSS:3.1/",
        "CVSS:3.1",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
        "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/",
        "CVSS:3.1/av:n/ac:l/pr:n/ui:n/s:u/c:h/i:h/a:h",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/ZZ:1",
        "CVSS:3.1/" + "AV:N/" * 2000,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\x00",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\n",
    ],
)
def test_parse_rejects_garbage(bad: str) -> None:
    with pytest.raises(ValueError):
        CvssVector.parse(bad)


def test_parse_rejects_non_string() -> None:
    with pytest.raises(ValueError):
        CvssVector.parse(None)  # type: ignore[arg-type]


def test_v30_and_v31_roundup_can_differ() -> None:
    assert Cvss3Calculator.roundup(5.000000001, "3.0") == 5.1
    assert Cvss3Calculator.roundup(5.000000001, "3.1") == 5.0


def test_scores_match_nvd_fixture() -> None:
    pages = [json.loads((FIX / name).read_text()) for name in ("nvd_page1.json", "nvd_page2.json")]
    checked = 0
    for page in pages:
        for item in page["vulnerabilities"]:
            for key in ("cvssMetricV31", "cvssMetricV30"):
                for metric in item["cve"].get("metrics", {}).get(key, []):
                    data = metric["cvssData"]
                    assert score(data["vectorString"]).base == data["baseScore"]
                    checked += 1
    assert checked >= 3
