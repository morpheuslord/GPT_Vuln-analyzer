"""Score and correlate say how many findings they received, from which tools, and what they did with them."""

from __future__ import annotations

from pathlib import Path

from gva.core.evidence import Severity
from gva.core.findings import FindingSet, ReconciliationState
from gva.tools.scoring.tool import ScoreInput, ScoreTool
from tests.tools.scoring.test_correlate import correlate, takeover_and_csp
from tests.tools.scoring.test_correlate import finding as corr_finding
from tests.tools.scoring.test_score_tool import LOG4J, context, data_dir, finding  # noqa: F401  (fixture)


def items(cov) -> dict[str, str]:  # type: ignore[no-untyped-def]
    return {i.label: i.value for i in cov.items}


async def test_score_coverage_counts_sources_lookups_and_scored(data_dir: Path) -> None:  # noqa: F811
    findings = FindingSet(
        findings=[finding(cves=[LOG4J], tool="nmap", rule_id="NMAP-VULN"), finding(), finding(subject="https://b/")]
    )
    tool = ScoreTool()
    raw = await tool.collect(ScoreInput(findings=findings, cves=["CVE-2099-0001"]), context(data_dir))
    cov = tool.analyse(raw).coverage
    found = items(cov)
    assert found["findings received"] == "3"
    assert found["sources"] == "http (2), nmap (1)"
    assert found["CVE ids given directly"] == "1"
    assert found["CVE lookups"] == "2 (1 known to the snapshot)"
    assert found["intel"].startswith("local snapshot")
    assert found["items scored"].endswith(" of 4")
    assert cov.summary.startswith("Received 3 findings from 2 tools and 1 CVE id; looked up 2 CVEs (1 known)")


async def test_score_without_intel_says_so(tmp_path: Path) -> None:
    tool = ScoreTool()
    raw = await tool.collect(ScoreInput(cves=[LOG4J]), context(tmp_path))
    assert items(tool.analyse(raw).coverage)["intel"] == "not available; every CVE stays unknown"


async def test_correlate_coverage_explains_links_and_skips(tmp_path: Path) -> None:
    unverified = corr_finding("c.example.com", "X-1", state=ReconciliationState.LLM_ONLY_UNVERIFIED)
    no_rule = corr_finding("d.example.com", None, severity=Severity.LOW)
    report = await correlate(tmp_path, [*takeover_and_csp(), unverified, no_rule])
    found = items(report.coverage)
    assert found["findings received"] == "4"
    assert found["sources"] == "http (1), subdomains (1)"
    assert found["findings correlated"] == "2 (2 without a rule id or unverified, 0 over the limit)"
    assert found["join keys found"].startswith("host (")
    made = len(report.findings)
    assert made >= 1 and found["links made"] == f"{made} linking 2 findings"
    assert report.coverage.summary.endswith(f"made {made} link{'s' if made != 1 else ''}.")


async def test_correlate_with_nothing_to_join(tmp_path: Path) -> None:
    report = await correlate(tmp_path, [corr_finding("not a host", "X-1")])
    found = items(report.coverage)
    assert found["join keys found"] == "none" and found["links made"] == "0 linking 0 findings"
