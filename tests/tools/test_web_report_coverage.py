"""Coverage carried by the shared web report builder."""

from gva.core.evidence import Coverage, Severity
from gva.tools.web_report import ReportBuilder


def test_builder_summarises_what_it_recorded_when_no_tool_coverage_is_set():
    out = ReportBuilder("jwt", "https://example.com/?token=secret", "jwt", max_facts=2)
    refs = [out.fact(f"f{n}", "k", n) for n in range(3)]
    out.finding("R-1", "GVA", "t", Severity.LOW, refs)
    out.skip("signature check")
    cov = out.build().coverage
    assert cov.summary == "jwt recorded 2 fact(s) and raised 1 finding(s)."
    assert {i.label: i.value for i in cov.items} == {
        "facts recorded": "2",
        "findings": "1",
        "checks skipped": "1",
        "facts left out": "1 over the cap of 2",
    }
    assert "secret" not in cov.model_dump_json()


def test_tool_coverage_replaces_the_builder_summary():
    out = ReportBuilder("tls", "example.com:443", "tls")
    out.cover(Coverage(summary="Probed 1 endpoint.", empty_reason=None))
    assert out.build().coverage.summary == "Probed 1 endpoint."
