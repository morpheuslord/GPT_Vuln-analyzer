"""SSVC decision tree and its input derivation."""

import pytest

from gva.core.evidence import Severity
from gva.intel.cvss import CvssVector
from gva.intel.ssvc import (
    Automatable,
    Exploitation,
    MissionWellbeing,
    SsvcInputs,
    SsvcTree,
    TechnicalImpact,
)

tree = SsvcTree.load()


def inputs(e: str, a: str, t: str, m: str) -> SsvcInputs:
    return SsvcInputs(
        exploitation=Exploitation(e),
        automatable=Automatable(a),
        technical_impact=TechnicalImpact(t),
        mission_wellbeing=MissionWellbeing(m),
    )


def test_table_complete_and_unique() -> None:
    assert len(tree.table) == 36


def test_incomplete_table_rejected() -> None:
    partial = dict(list(tree.table.items())[:-1])
    with pytest.raises(ValueError, match="every input combination"):
        SsvcTree(partial)
    with pytest.raises(ValueError):
        SsvcTree({**tree.table, ("none", "no", "partial", "low"): "bogus"})


@pytest.mark.parametrize(
    ("row", "outcome", "severity"),
    [
        (("active", "yes", "total", "high"), "Act", Severity.CRITICAL),
        (("active", "no", "total", "high"), "Act", Severity.CRITICAL),
        (("none", "no", "partial", "low"), "Track", Severity.LOW),
        (("none", "no", "total", "high"), "Track*", Severity.MEDIUM),
        (("none", "yes", "partial", "high"), "Attend", Severity.HIGH),
        (("public poc", "no", "total", "medium"), "Track*", Severity.MEDIUM),
        (("active", "yes", "partial", "low"), "Attend", Severity.HIGH),
    ],
)
def test_known_rows(row: tuple[str, str, str, str], outcome: str, severity: Severity) -> None:
    decision = tree.decide(inputs(*row))
    assert decision.outcome == outcome and decision.severity == severity


def test_every_row_decides() -> None:
    for key in tree.table:
        assert tree.decide(inputs(*key)).outcome in {"Track", "Track*", "Attend", "Act"}


def test_kev_overrides_low_epss() -> None:
    value, why = tree.derive_exploitation(kev=True, exploit_refs=0, epss=0.0001)
    assert value is Exploitation.ACTIVE and "KEV" in why


def test_epss_alone_gives_poc_with_epss_inferred_rationale() -> None:
    value, why = tree.derive_exploitation(kev=False, exploit_refs=0, epss=0.9)
    assert value is Exploitation.POC and "epss-inferred" in why


def test_exploit_refs_give_poc() -> None:
    assert tree.derive_exploitation(False, 2, 0.0)[0] is Exploitation.POC


def test_unknown_kev_and_epss_gives_none_and_says_unknown() -> None:
    value, why = tree.derive_exploitation(None, 0, None)
    assert value is Exploitation.NONE and "unknown" in why


def test_low_epss_no_refs_is_none() -> None:
    assert tree.derive_exploitation(False, 0, 0.01)[0] is Exploitation.NONE


def test_conservative_inputs_marks_assumed() -> None:
    got = tree.conservative_inputs(exploitation=Exploitation.ACTIVE)
    assert got.exploitation is Exploitation.ACTIVE
    assert got.technical_impact is TechnicalImpact.TOTAL and got.automatable is Automatable.YES
    assert got.assumed == ["automatable", "technical_impact", "mission_wellbeing"]
    assert "assumed" in " ".join(tree.decide(got).rationale)


def test_conservative_inputs_rejects_unknown_names() -> None:
    with pytest.raises(ValueError):
        tree.conservative_inputs(severity="high")


def test_vector_derivations() -> None:
    critical = CvssVector.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    local = CvssVector.parse("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:H")
    v4 = CvssVector.parse("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    needs_pre = CvssVector.parse("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    assert tree.automatable_from_vector(critical) is Automatable.YES
    assert tree.technical_impact_from_vector(critical) is TechnicalImpact.TOTAL
    assert tree.automatable_from_vector(local) is Automatable.NO
    assert tree.technical_impact_from_vector(local) is TechnicalImpact.PARTIAL
    assert tree.automatable_from_vector(v4) is Automatable.YES
    assert tree.automatable_from_vector(needs_pre) is Automatable.NO
    assert tree.technical_impact_from_vector(v4) is TechnicalImpact.TOTAL


def test_proposal_fills_only_assumed_values_with_evidence() -> None:
    base = tree.conservative_inputs(exploitation=Exploitation.NONE)
    merged = tree.merge_proposal(base, {"technical_impact": "Partial", "automatable": "no"}, evidence=True)
    assert merged.technical_impact is TechnicalImpact.PARTIAL and merged.automatable is Automatable.NO
    assert merged.proposed == ["technical_impact", "automatable"]
    assert "technical_impact" not in merged.assumed


def test_proposal_without_evidence_or_for_known_value_is_ignored() -> None:
    base = tree.conservative_inputs()
    assert tree.merge_proposal(base, {"technical_impact": "partial"}, evidence=False) == base
    known = tree.conservative_inputs(technical_impact=TechnicalImpact.TOTAL)
    kept = tree.merge_proposal(known, {"technical_impact": "partial"}, evidence=True)
    assert kept.technical_impact is TechnicalImpact.TOTAL


def test_llm_proposal_cannot_touch_exploitation_or_mission_or_use_junk() -> None:
    base = tree.conservative_inputs(exploitation=Exploitation.NONE)
    proposal: dict = {"exploitation": "active", "mission_wellbeing": "low"}
    proposal |= {"technical_impact": "huge", "automatable": 5}
    merged = tree.merge_proposal(base, proposal, evidence=True)
    assert merged.exploitation is Exploitation.NONE and merged.mission_wellbeing is MissionWellbeing.MEDIUM
    assert merged.technical_impact is TechnicalImpact.TOTAL and merged.automatable is Automatable.YES


def test_decide_rejects_unknown_enum_value() -> None:
    with pytest.raises(ValueError):
        Exploitation("sometimes")
