"""Report writers: JSON, SARIF, Markdown and HTML, including hostile text and empty runs."""

import json
import re
from datetime import UTC, datetime
from pathlib import Path

import jsonschema
import pytest

from gva.core.evidence import DetFinding, Severity
from gva.core.findings import (
    Confidence,
    Finding,
    Ledger,
    Origin,
    ProviderView,
    ReconciliationState,
    Stance,
    VerificationStatus,
)
from gva.core.results import Diff, RunResult
from gva.errors import ConfigError
from gva.report import get_writer, writers

SARIF_SCHEMA = json.loads((Path(__file__).parent / "sarif-2.1.0.json").read_text())
ALL_FORMATS = ["json", "sarif", "markdown", "html"]


def make_finding(
    key: str = "a",
    title: str = "Missing HSTS header",
    severity: Severity = Severity.MEDIUM,
    state: ReconciliationState = ReconciliationState.DET_ONLY,
    origin: Origin = Origin.DETERMINISTIC,
    rule_id: str | None = "HDR-001",
    subject: str = "example.com",
) -> Finding:
    det = (
        DetFinding(
            rule_id=rule_id,
            rule_source="gva",
            rule_version="1",
            title=title,
            severity=severity,
            subject=subject,
            fact_refs=["f1"],
            rule_confidence=0.9,
        )
        if rule_id
        else None
    )
    return Finding(
        fingerprint=Finding.make_fingerprint("headers", subject, key),
        tool="headers",
        subject=subject,
        title=title,
        severity=severity,
        state=state,
        origin=origin,
        rule_id=rule_id,
        fact_refs=["f1"],
        evidence_refs=[],
        det_finding=det,
        llm_views=[],
        verification=VerificationStatus.NOT_CHECKED,
        confidence=Confidence(rule=0.9, llm_verbalized=None, provider_agreement=None, self_consistency=None),
        needs_review=False,
        summary="Header is absent.",
        cwe="CWE-319",
        cves=[],
    )


def make_result(findings: list[Finding] | None = None, hypotheses: list[Finding] | None = None) -> RunResult:
    stamp = datetime(2026, 12, 16, 10, 0, tzinfo=UTC)
    return RunResult(
        run_id="run-1",
        kind="tool",
        name="headers",
        started=stamp,
        finished=stamp,
        ledger=Ledger(run_id="run-1", findings=findings or [], hypotheses=hypotheses or [], errors={"llm": "429"}),
        reports=[],
        errors={"tool": "timeout"},
    )


def mixed_result() -> RunResult:
    return make_result(
        findings=[
            make_finding("a", severity=Severity.CRITICAL),
            make_finding("b", severity=Severity.HIGH),
            make_finding("c", severity=Severity.MEDIUM),
            make_finding("d", severity=Severity.LOW, rule_id="HDR-002"),
            make_finding(
                "e",
                severity=Severity.INFO,
                rule_id=None,
                origin=Origin.LLM,
                state=ReconciliationState.LLM_ONLY_SUPPORTED,
            ),
        ],
        hypotheses=[make_finding("h", title="Maybe SSRF", state=ReconciliationState.LLM_ONLY_UNVERIFIED)],
    )


def test_json_schema_key_and_roundtrip() -> None:
    result = mixed_result()
    doc = json.loads(get_writer("json").render(result, None))
    assert doc["schema"] == "gva.report/1"
    assert doc["diff"] is None
    assert doc["run"]["run_id"] == "run-1"
    assert [Finding.model_validate(f) for f in doc["findings"]] == result.ledger.findings
    assert [Finding.model_validate(f) for f in doc["hypotheses"]] == result.ledger.hypotheses
    assert doc["errors"] == {"llm": "429", "tool": "timeout"}


def test_json_includes_diff() -> None:
    result = mixed_result()
    gone = make_finding("gone", title="Old issue")
    diff = Diff(new=result.ledger.findings[:1], unchanged=result.ledger.findings[1:], resolved=[gone])
    doc = json.loads(get_writer("json").render(result, diff))
    assert [f["title"] for f in doc["diff"]["resolved"]] == ["Old issue"]
    assert len(doc["diff"]["new"]) == 1


def test_sarif_validates_against_schema() -> None:
    result = mixed_result()
    diff = Diff(new=result.ledger.findings[:2], unchanged=result.ledger.findings[2:], resolved=[make_finding("gone")])
    for d in (None, diff):
        jsonschema.validate(json.loads(get_writer("sarif").render(result, d)), SARIF_SCHEMA)


def test_sarif_levels_and_baseline_state() -> None:
    result = mixed_result()
    gone = make_finding("gone", severity=Severity.LOW)
    diff = Diff(new=result.ledger.findings[:1], unchanged=result.ledger.findings[1:], resolved=[gone])
    sarif = json.loads(get_writer("sarif").render(result, diff))
    assert sarif["version"] == "2.1.0"
    (run,) = sarif["runs"]
    assert run["tool"]["driver"]["name"] == "GVA"
    by_print = {r["partialFingerprints"]["gvaFingerprint/v1"]: r for r in run["results"]}
    levels = [by_print[f.fingerprint]["level"] for f in result.ledger.findings]
    assert levels == ["error", "error", "warning", "note", "note"]
    assert by_print[result.ledger.findings[0].fingerprint]["baselineState"] == "new"
    assert by_print[result.ledger.findings[1].fingerprint]["baselineState"] == "unchanged"
    assert by_print[gone.fingerprint]["baselineState"] == "absent"
    props = by_print[result.ledger.findings[0].fingerprint]["properties"]
    assert props["state"] == "DET_ONLY"
    assert props["origin"] == "DETERMINISTIC"
    assert props["fingerprint"] == result.ledger.findings[0].fingerprint


def test_sarif_llm_only_finding_uses_llm_rule() -> None:
    sarif = json.loads(get_writer("sarif").render(mixed_result(), None))
    run = sarif["runs"][0]
    llm_results = [r for r in run["results"] if r["ruleId"] == "GVA-LLM"]
    assert len(llm_results) == 1
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert "GVA-LLM" in rule_ids and "HDR-001" in rule_ids
    assert len(rule_ids) == len(set(rule_ids))
    # ruleIndex must point at the matching rule
    for r in run["results"]:
        assert rule_ids[r["ruleIndex"]] == r["ruleId"]


def test_sarif_without_diff_has_no_baseline_state() -> None:
    sarif = json.loads(get_writer("sarif").render(mixed_result(), None))
    assert all("baselineState" not in r for r in sarif["runs"][0]["results"])


def test_markdown_escapes_pipes_and_headings() -> None:
    nasty = make_finding("x", title="# Heading | pipe `tick`\nnext line", subject="a|b")
    out = get_writer("markdown").render(make_result([nasty]), None)
    row = next(line for line in out.splitlines() if "pipe" in line)
    assert r"\|" in row
    assert "\\`tick\\`" in row
    assert "\\# Heading" in row
    assert not re.search(r"(?<!\\)\|\s*#", row)
    # a title with a newline must not break the table row
    assert "next line" in row


def test_markdown_sections_hypotheses_and_diff() -> None:
    result = mixed_result()
    diff = Diff(new=result.ledger.findings[:1], unchanged=[], resolved=[make_finding("gone", title="Old issue")])
    out = get_writer("markdown").render(result, diff)
    headings = ("## Summary", "## DET_ONLY", "## LLM_ONLY_SUPPORTED", "## Hypotheses", "## Changes since last run")
    for heading in headings:
        assert heading in out
    assert "Maybe SSRF" in out
    assert "Old issue" in out
    assert "timeout" in out


def test_html_escapes_script_in_title() -> None:
    bad = make_finding("x", title="<script>alert(1)</script>", subject='"><img src=x onerror=alert(2)>')
    out = get_writer("html").render(make_result([bad], [bad]), None)
    assert "<script>alert(1)</script>" not in out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in out
    assert "<img src=x" not in out


def test_html_has_no_external_assets() -> None:
    out = get_writer("html").render(mixed_result(), None)
    assert not re.search(r"(src|href)\s*=\s*[\"']?(https?:)?//", out)
    assert "<link" not in out and "<script" not in out


@pytest.mark.parametrize("fmt", ALL_FORMATS)
def test_empty_ledger_reports_valid(fmt: str) -> None:
    out = get_writer(fmt).render(make_result(), None)
    assert out.strip()
    if fmt == "json":
        doc = json.loads(out)
        assert doc["findings"] == [] and doc["hypotheses"] == []
    if fmt == "sarif":
        sarif = json.loads(out)
        jsonschema.validate(sarif, SARIF_SCHEMA)
        assert sarif["runs"][0]["results"] == []


@pytest.mark.parametrize("fmt", ALL_FORMATS)
def test_all_formats_survive_hostile_text(fmt: str) -> None:
    text = "[bold red]x[/] \x1b[31m \u202e \u0000 \ud7ff \U0001f600 " + "A" * 70_000
    f = make_finding("h", title=text, subject=text)
    out = get_writer(fmt).render(make_result([f]), Diff(new=[f], unchanged=[], resolved=[]))
    assert out
    if fmt == "sarif":
        jsonschema.validate(json.loads(out), SARIF_SCHEMA)


def test_unknown_format_raises() -> None:
    with pytest.raises(ConfigError, match="pdf"):
        get_writer("pdf")
    with pytest.raises(ConfigError):
        get_writer("")


def test_get_writer_aliases_and_registry() -> None:
    assert get_writer("MD").format == "markdown"
    assert get_writer(" Json ").format == "json"
    assert set(writers) == set(ALL_FORMATS)
    assert {writers[k].extension for k in writers} == {"json", "sarif", "md", "html"}


@pytest.mark.parametrize("fmt", ALL_FORMATS)
def test_write_creates_dir_and_named_file(fmt: str, tmp_path: Path) -> None:
    writer = get_writer(fmt)
    path = writer.write(mixed_result(), None, tmp_path / "deep" / "out")
    assert path.name == f"gva-run-1.{writer.extension}"
    assert path.read_text(encoding="utf-8") == writer.render(mixed_result(), None)


def test_write_sanitises_hostile_run_id(tmp_path: Path) -> None:
    result = make_result()
    result.run_id = "../../etc/evil"
    path = get_writer("json").write(result, None, tmp_path)
    assert path.parent == tmp_path
    assert "/" not in path.name


def test_write_to_unwritable_dir_raises_config_error(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("not a directory")
    with pytest.raises(ConfigError):
        get_writer("json").write(make_result(), None, blocker / "sub")
    with pytest.raises(ConfigError):
        get_writer("json").write(make_result(), None, blocker)


def test_unverified_llm_finding_never_rises_above_note() -> None:
    risky = make_finding(
        "u", severity=Severity.HIGH, origin=Origin.LLM, rule_id=None, state=ReconciliationState.LLM_ONLY_UNVERIFIED
    )
    conflict = make_finding("c2", severity=Severity.CRITICAL, state=ReconciliationState.CONFLICT)
    result = make_result([risky, conflict])
    diff = Diff(new=[risky], unchanged=[], resolved=[conflict])
    for d in (None, diff):
        run = json.loads(get_writer("sarif").render(result, d))["runs"][0]
        assert {r["level"] for r in run["results"]} == {"note"}
        assert {r["properties"]["state"] for r in run["results"]} == {"LLM_ONLY_UNVERIFIED", "CONFLICT"}


def analysed_finding() -> Finding:
    view = ProviderView(
        label="provider-A",
        blind_claimed=True,
        stance=Stance.AGREE,
        changed_from_blind=False,
        justification="llm says <b>bad</b> | `x`",
        cited_fact_ids=["f1"],
        possible_sycophancy=False,
    )
    f = make_finding("both", title="Both sides", state=ReconciliationState.AGREE, origin=Origin.BOTH)
    assert f.det_finding is not None
    f.det_finding.description = "det says <i>hi</i> | `y`"
    f.llm_views = [view]
    f.confidence.llm_verbalized = 0.75
    f.needs_review = True
    return f


@pytest.mark.parametrize("fmt", ["markdown", "html"])
def test_both_analyses_are_rendered_and_escaped(fmt: str) -> None:
    out = get_writer(fmt).render(make_result([analysed_finding()]), None)
    assert "HDR-001" in out
    assert "provider-A" in out and "AGREE" in out and "0.75" in out
    assert "NOT_CHECKED" in out and "needs review: yes" in out
    assert "<b>" not in out and "<i>" not in out
    if fmt == "markdown":
        assert "\\<b\\>bad" in out
        assert "\\|" in out


@pytest.mark.parametrize("fmt", ["json", "sarif", "markdown", "html"])
def test_lone_surrogate_becomes_config_error_or_writes(fmt: str, tmp_path: Path) -> None:
    f = make_finding("s", title="bad \ud800 title")
    try:
        path = get_writer(fmt).write(make_result([f]), None, tmp_path)
    except ConfigError:
        return
    assert path.exists()
