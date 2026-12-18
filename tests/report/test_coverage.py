"""What was analysed: the shared helper and its section in every report format."""

import json
from pathlib import Path

import jsonschema
import pytest

from gva.core.evidence import Coverage, CoverageItem, DeterministicReport, DetFinding, Fact, Severity
from gva.core.results import RunResult
from gva.report import coverage as cov
from gva.report import get_writer
from tests.report.test_writers import make_finding, make_result

SARIF_SCHEMA = json.loads((Path(__file__).parent / "sarif-2.1.0.json").read_text())
ESC = "\x1b"
HOSTILE = f"<script>alert(1)</script> | `x` # [a](b) {ESC}[31mred password=hunter2 \u202eevil"


def filled(stored: bool = True) -> Coverage:
    return Coverage(
        summary="Read 3 files (2.1 kB): 40 access log records",
        items=[CoverageItem(label="files read", value="3 of 3"), CoverageItem(label="formats", value="nginx (3)")],
        sample=["GET /index.html 200", HOSTILE],
        stored=stored,
    )


def det_report(
    coverage: Coverage | None = None, facts: int = 2, warnings: list[str] | None = None
) -> DeterministicReport:
    fact_list = [
        Fact(fact_id=f"f{i}", kind="port" if i % 2 else "host", subject="h", value=i, source="s") for i in range(facts)
    ]
    return DeterministicReport(
        tool="logs",
        subject="/var/log/nginx",
        facts=fact_list,
        findings=[],
        warnings=warnings or [],
        checks_skipped=["geo: no key"],
        coverage=coverage or Coverage(),
    )


def with_reports(*reports: DeterministicReport, findings: bool = False) -> RunResult:
    result = make_result([make_finding()] if findings else [])
    return result.model_copy(update={"reports": list(reports)})


def test_describe_keeps_a_filled_coverage() -> None:
    coverage = filled()
    assert cov.describe(det_report(coverage)) is coverage


def test_fallback_counts_facts_by_kind_and_lists_warnings_and_skips() -> None:
    built = cov.describe(det_report(facts=3, warnings=["slow host"]))
    assert built.summary == "3 facts about /var/log/nginx (host (2), port (1))"
    lines = cov.item_lines(built)
    assert "facts: 3" in lines and "fact kinds: host (2), port (1)" in lines
    assert "warnings: slow host" in lines and "checks skipped: geo: no key" in lines
    assert built.empty_reason is None


def test_fallback_explains_an_empty_report() -> None:
    assert cov.describe(det_report(facts=0)).empty_reason == "the tool reported no facts"
    assert cov.describe(det_report(facts=0, warnings=["host down"])).empty_reason == "host down"


def test_fallback_keeps_the_dry_run_flag() -> None:
    assert cov.describe(det_report(Coverage(stored=False))).stored is False


def test_sample_lines_are_masked_cleaned_and_capped() -> None:
    lines = cov.sample_lines(filled(), 5)
    assert len(lines) == 2
    assert "hunter2" not in lines[1] and "password=REDACTED" in lines[1]
    assert ESC not in lines[1] and "\u202e" not in lines[1]
    assert cov.sample_lines(filled(), 1) == ["GET /index.html 200"]
    assert cov.sample_lines(filled(), 0) == []
    assert cov.sample_lines(Coverage(sample=["x" * 300]), 9)[0].startswith("x")


def test_text_block_for_an_empty_run_and_a_dry_run() -> None:
    (view,) = cov.views(with_reports(det_report(filled(stored=False))))
    lines = cov.text_block(view, 1, empty=True)
    assert lines[0] == "No findings in logs on /var/log/nginx: Read 3 files (2.1 kB): 40 access log records"
    assert "  files read: 3 of 3" in lines and "    GET /index.html 200" in lines
    assert lines[-1] == f"  {cov.DRY_RUN_TEXT}"
    heading = cov.text_block(view, 0)[0]
    assert heading.startswith("What was analysed (logs on /var/log/nginx): Read 3 files")


def test_summary_line_falls_back_to_the_empty_reason() -> None:
    (view,) = cov.views(with_reports(det_report(Coverage(empty_reason="bucket was empty"))))
    assert cov.summary_line(view) == "nothing was analysed: bucket was empty"
    assert view.fallback is False


def test_views_clean_hostile_tool_and_subject() -> None:
    report = det_report(filled()).model_copy(update={"subject": f"a{ESC}[2Jb\nc"})
    (view,) = cov.views(with_reports(report))
    assert view.subject == "ab c"


def test_markdown_section_is_escaped() -> None:
    text = get_writer("markdown").render(with_reports(det_report(filled(stored=False))), None)
    assert "## What was analysed" in text and "### logs on /var/log/nginx" in text
    assert "No findings in logs on /var/log/nginx: Read 3 files" in text
    assert "- files read: 3 of 3" in text and "**Dry run: nothing was stored.**" in text
    assert "<script>" not in text and "\\<script\\>" in text and "hunter2" not in text and ESC not in text


def test_markdown_with_findings_uses_the_summary_not_no_findings() -> None:
    text = get_writer("markdown").render(with_reports(det_report(filled()), findings=True), None)
    assert "No findings" not in text and "Read 3 files (2.1 kB)" in text


def test_html_section_is_escaped() -> None:
    text = get_writer("html").render(with_reports(det_report(filled(stored=False))), None)
    assert "<h2>What was analysed</h2>" in text and "<dt>files read</dt><dd>3 of 3</dd>" in text
    assert '<pre class="sample">' in text and "&lt;script&gt;" in text and "<script>" not in text
    assert "Dry run: nothing was stored" in text and "hunter2" not in text and ESC not in text


def test_json_and_sarif_carry_coverage() -> None:
    result = with_reports(det_report(filled()), det_report(facts=1))
    document = json.loads(get_writer("json").render(result, None))
    first, second = document["coverage"]
    assert first["summary"].startswith("Read 3 files") and first["fallback"] is False
    assert second["fallback"] is True and second["summary"].startswith("1 fact about")
    sarif = json.loads(get_writer("sarif").render(result, None))
    jsonschema.validate(sarif, SARIF_SCHEMA)
    coverage = sarif["runs"][0]["properties"]["coverage"]
    assert coverage[0]["items"][0] == {"label": "files read", "value": "3 of 3"}


@pytest.mark.parametrize("fmt", ["json", "sarif", "markdown", "html"])
def test_coverage_can_be_turned_off(fmt: str) -> None:
    text = get_writer(fmt, coverage=False).render(with_reports(det_report(filled())), None)
    assert "Read 3 files" not in text


def test_a_rule_finding_counts_in_the_view() -> None:
    finding = DetFinding(
        rule_id="R",
        rule_source="gva",
        rule_version="1",
        title="t",
        severity=Severity.LOW,
        subject="h",
        fact_refs=["f0"],
        rule_confidence=0.5,
    )
    report = det_report(filled()).model_copy(update={"findings": [finding]})
    (view,) = cov.views(with_reports(report))
    assert view.finding_count == 1
