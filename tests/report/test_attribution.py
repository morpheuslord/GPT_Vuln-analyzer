"""Credit for rules GVA did not write: shown in JSON, SARIF, Markdown, HTML and the TUI line."""

from __future__ import annotations

import json

import pytest

from gva.core.evidence import DetFinding, Severity
from gva.core.findings import Finding
from gva.ingest.detectors import DetectorHit
from gva.ingest.tool import IngestTool
from gva.report import get_writer
from tests.report.test_writers import make_finding, make_result

CREDIT = "Rule: Evil <b>login</b> by Ann | Author, SigmaHQ (DRL-1.1)"


def credited(finding: Finding, text: str = CREDIT) -> Finding:
    det = finding.det_finding
    assert det is not None
    return finding.model_copy(update={"det_finding": det.model_copy(update={"attribution": text})})


def test_hit_attribution_text() -> None:
    hit = DetectorHit(
        rule_id="sigmahq:abc", rule_source="sigmahq", title="Odd login", severity=Severity.HIGH, subject="alice",
        rule_author="Ann Author", rule_license="DRL-1.1", rule_pack="SigmaHQ",
    )  # fmt: skip
    assert hit.attribution() == "Rule: Odd login by Ann Author, SigmaHQ (DRL-1.1)"
    assert hit.model_copy(update={"rule_author": ""}).attribution() == "Rule: Odd login, SigmaHQ (DRL-1.1)"
    # A rule GVA wrote has no pack, so there is nothing to credit.
    assert (
        DetectorHit(
            rule_id="GVA-ING-021", rule_source="gva", title="t", severity=Severity.LOW, subject="s"
        ).attribution()
        == ""
    )


def test_hit_round_trips_with_the_credit_fields() -> None:
    hit = DetectorHit(
        rule_id="x:1", rule_source="x", title="t", severity=Severity.LOW, subject="s", rule_author="a",
        rule_license="MIT", rule_pack="X pack", rule_format="sigma",
    )  # fmt: skip
    assert DetectorHit.model_validate(hit.model_dump(mode="json")) == hit
    assert DetectorHit.model_validate_json(hit.model_dump_json()).attribution() == hit.attribution()


def test_the_finding_carries_the_credit() -> None:
    hit = DetectorHit(
        rule_id="x:1", rule_source="x", title="t", severity=Severity.LOW, subject="s", rule_author="a",
        rule_license="MIT", rule_pack="X pack",
    )  # fmt: skip
    finding = IngestTool._finding(hit, {"source"}, {})
    assert isinstance(finding, DetFinding) and finding.attribution == "Rule: t by a, X pack (MIT)"


def test_json_has_the_credit() -> None:
    result = make_result([credited(make_finding())])
    doc = json.loads(get_writer("json").render(result, None))
    assert doc["findings"][0]["det_finding"]["attribution"] == CREDIT


def test_sarif_has_the_credit_on_the_rule() -> None:
    result = make_result([credited(make_finding())])
    doc = json.loads(get_writer("sarif").render(result, None))
    rule = doc["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["properties"]["attribution"] == CREDIT and rule["properties"]["tags"] == ["CWE-319"]


def test_markdown_has_the_credit_escaped() -> None:
    text = get_writer("markdown").render(make_result([credited(make_finding())]), None)
    assert "Rule: Evil \\<b\\>login\\</b\\> by Ann \\| Author, SigmaHQ (DRL-1.1)" in text


def test_html_has_the_credit_escaped() -> None:
    html = get_writer("html").render(make_result([credited(make_finding())]), None)
    assert "Evil &lt;b&gt;login&lt;/b&gt; by Ann | Author, SigmaHQ (DRL-1.1)" in html and "<b>login</b>" not in html


@pytest.mark.parametrize("fmt", ["json", "sarif", "markdown", "html"])
def test_gva_rules_get_no_credit_line(fmt: str) -> None:
    out = get_writer(fmt).render(make_result([make_finding()]), None)
    assert "Rule: " not in out and 'attribution": "' not in out.replace('"attribution": ""', "")


def test_tui_ledger_shows_the_credit() -> None:
    from types import SimpleNamespace

    from gva.interfaces.tui.ledger import LedgerView

    view = object.__new__(LedgerView)
    view._facts = lambda: {}  # type: ignore[method-assign]
    palette = SimpleNamespace(muted="dim")
    text = LedgerView._rules_text(view, credited(make_finding()), palette)  # type: ignore[arg-type]
    assert "Rule: Evil" in text.plain and "SigmaHQ (DRL-1.1)" in text.plain
    plain = LedgerView._rules_text(view, make_finding(), palette)  # type: ignore[arg-type]
    assert "Rule: " not in plain.plain
