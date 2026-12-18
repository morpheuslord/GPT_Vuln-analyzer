"""The "What was analysed" block after ``gva scan``, ``gva ingest`` and ``gva run``.

Every collaborator (runner, findings database, writers, workflow engine) is faked, so these
tests only check what the CLI prints and which flags and settings decide it.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import typer
from typer.testing import CliRunner

from gva.core.evidence import Coverage, CoverageItem, DeterministicReport, Fact, Severity
from gva.core.findings import Confidence, Finding, Ledger, Origin, ReconciliationState, VerificationStatus
from gva.core.results import Diff, RunResult
from gva.errors import ExitCode
from gva.interfaces.cli import app as cli
from gva.interfaces.cli import ingest as ingest_cli
from gva.interfaces.cli.coverage import CoveragePrinter
from gva.interfaces.cli.run import register as register_run
from gva.report import get_writer
from gva.scope import SafetyTier
from gva.settings import Settings

ESC = "\x1b"
COVERAGE = Coverage(
    summary="Read 50 S3 objects (12.3 MB): 48,210 VPC flow records",
    items=[
        CoverageItem(label="objects read", value="50 of 312"),
        CoverageItem(label="formats", value="aws_vpc_flow (50)"),
        CoverageItem(label="time range", value="2026-12-17 08:00 to 2026-12-18 08:00 UTC"),
    ],
    sample=[
        "2 123456789010 eni-1 10.0.0.1 10.0.0.2 443 49152 6 10 840 ACCEPT OK",
        f"token=hunter2secret {ESC}[31mred{ESC}[0m",
        "line three",
        "line four",
        "line five",
    ],
    stored=False,
)


def finding() -> Finding:
    return Finding(
        fingerprint=Finding.make_fingerprint("ingest", "s3://bucket/", "Port scan"),
        tool="ingest",
        subject="s3://bucket/",
        title="Port scan",
        severity=Severity.HIGH,
        state=ReconciliationState.DET_ONLY,
        origin=Origin.DETERMINISTIC,
        rule_id="R1",
        fact_refs=[],
        evidence_refs=[],
        det_finding=None,
        llm_views=[],
        verification=VerificationStatus.NOT_CHECKED,
        confidence=Confidence(rule=0.9, llm_verbalized=None, provider_agreement=None, self_consistency=None),
        needs_review=False,
        summary="",
        cwe=None,
        cves=[],
    )


def report(coverage: Coverage | None = None, tool: str = "ingest", facts: int = 0) -> DeterministicReport:
    return DeterministicReport(
        tool=tool,
        subject="s3://bucket/",
        facts=[Fact(fact_id=f"f{i}", kind="flow", subject="10.0.0.1", value=i, source="s") for i in range(facts)],
        findings=[],
        coverage=coverage or Coverage(),
    )


def run_result(
    findings: list[Finding] | None = None, reports: list[DeterministicReport] | None = None, name: str = "ingest"
) -> RunResult:
    now = datetime.now(UTC)
    return RunResult(
        run_id="run-1",
        kind="tool",
        name=name,
        started=now,
        finished=now,
        ledger=Ledger(run_id="run-1", findings=findings or [], hypotheses=[], errors={}),
        reports=reports if reports is not None else [report(COVERAGE)],
        errors={},
    )


class FakeRunner:
    def __init__(self) -> None:
        self.result = run_result()

    async def run_tool(self, name: str, inputs: Any, guard: Any, **kwargs: Any) -> RunResult:
        return self.result


class FakeDB:
    def __init__(self, path: Path) -> None:
        pass

    def diff(self, result: RunResult, previous: str | None) -> Diff:
        return Diff(new=list(result.ledger.findings), unchanged=[], resolved=[])

    def last_run_id(self, name: str, before: str | None = None) -> str | None:
        return None

    def record(self, result: RunResult) -> None:
        pass


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> FakeRunner:
    monkeypatch.setenv("COLUMNS", "300")  # one line per message, whatever the terminal
    runner = FakeRunner()
    monkeypatch.setattr(ingest_cli, "build_runner", lambda settings: runner)
    monkeypatch.setattr(cli, "build_runner", lambda settings: runner)
    monkeypatch.setattr(cli, "FindingsDB", FakeDB)
    monkeypatch.delenv("GVA_MFA_TOKEN", raising=False)
    monkeypatch.chdir(tmp_path)
    return runner


def ingest(*args: str, env: dict[str, str] | None = None) -> Any:
    root = typer.Typer(cls=cli.GVAGroup, rich_markup_mode=None)
    root.add_typer(ingest_cli.app, name="ingest")

    @root.command("noop")
    def noop() -> None:
        """Keeps the root a group."""

    return CliRunner().invoke(root, ["ingest", *args], env={"COLUMNS": "300", **(env or {})})


def test_empty_result_says_what_was_analysed_without_an_empty_table(fake: FakeRunner, tmp_path: Path) -> None:
    out = ingest(str(tmp_path), "--dry-run", "--no-color", "--progress", "off")
    assert out.exit_code == 0, out.output
    assert "┏" not in out.output and "Severity" not in out.output
    assert "No findings in ingest on s3://bucket/: Read 50 S3 objects (12.3 MB): 48,210 VPC flow records" in out.output
    assert "objects read: 50 of 312" in out.output
    assert "time range: 2026-12-17 08:00 to 2026-12-18 08:00 UTC" in out.output
    assert "Dry run: nothing was stored" in out.output
    assert out.output.rstrip().endswith("run run-1: 0 findings, 0 new")


def test_samples_follow_settings_and_are_masked_and_cleaned(fake: FakeRunner, tmp_path: Path) -> None:
    out = ingest(str(tmp_path), "--progress", "off")
    assert "sample:" in out.output and "line three" in out.output and "line four" not in out.output
    assert "hunter2secret" not in out.output and "token=REDACTED" in out.output
    assert ESC not in out.output
    none = ingest(str(tmp_path), "--progress", "off", env={"GVA_COVERAGE__SAMPLE_LINES": "0"})
    assert "sample:" not in none.output and "objects read" in none.output


def test_verbose_shows_every_sample_line(fake: FakeRunner, tmp_path: Path) -> None:
    out = ingest(str(tmp_path), "--progress", "off", "-v", env={"GVA_COVERAGE__SAMPLE_LINES": "0"})
    assert "line five" in out.output


def test_findings_keep_the_table_and_add_the_block(fake: FakeRunner, tmp_path: Path) -> None:
    fake.result = run_result([finding()])
    out = ingest(str(tmp_path), "--progress", "off")
    assert "Port scan" in out.output
    assert "What was analysed (ingest on s3://bucket/): Read 50 S3 objects" in out.output
    assert "No findings" not in out.output
    assert out.output.index("Port scan") < out.output.index("What was analysed")
    assert "run run-1: 1 findings, 1 new" in out.output


def test_no_coverage_flag_and_setting_hide_the_block(fake: FakeRunner, tmp_path: Path) -> None:
    out = ingest(str(tmp_path), "--progress", "off", "--no-coverage")
    assert "objects read" not in out.output and "No findings." in out.output
    assert "run run-1: 0 findings, 0 new" in out.output
    off = ingest(str(tmp_path), "--progress", "off", env={"GVA_COVERAGE__SHOW": "false"})
    assert "objects read" not in off.output
    forced = ingest(str(tmp_path), "--progress", "off", "--coverage", env={"GVA_COVERAGE__SHOW": "false"})
    assert "objects read" in forced.output


def test_quiet_hides_the_block(fake: FakeRunner, tmp_path: Path) -> None:
    out = ingest(str(tmp_path), "--quiet", "--coverage")
    assert out.exit_code == 0 and out.output.strip() == ""


def test_a_report_without_coverage_gets_a_fallback(fake: FakeRunner, tmp_path: Path) -> None:
    fake.result = run_result(reports=[report(facts=3)])
    out = ingest(str(tmp_path), "--progress", "off")
    assert "No findings in ingest on s3://bucket/: 3 facts about s3://bucket/ (flow (3))" in out.output
    assert "facts: 3" in out.output
    fake.result = run_result(reports=[report(facts=0)])
    out = ingest(str(tmp_path), "--progress", "off")
    assert "the tool reported no facts" in out.output


def test_json_report_carries_coverage(fake: FakeRunner, tmp_path: Path) -> None:
    out = ingest(str(tmp_path), "--progress", "off", "-o", "json", "--out-dir", str(tmp_path / "out"))
    assert out.exit_code == 0, out.output
    document = json.loads((tmp_path / "out" / "gva-run-1.json").read_text())
    (entry,) = document["coverage"]
    assert entry["summary"].startswith("Read 50 S3 objects") and entry["stored"] is False
    assert {"label": "objects read", "value": "50 of 312"} in entry["items"]
    assert all("hunter2secret" not in line for line in entry["sample"])
    hidden = ingest(
        str(tmp_path),
        "--progress",
        "off",
        "-o",
        "json",
        "--out-dir",
        str(tmp_path / "off"),
        env={"GVA_COVERAGE__IN_REPORTS": "false"},
    )
    assert hidden.exit_code == 0
    assert json.loads((tmp_path / "off" / "gva-run-1.json").read_text())["coverage"] == []


def test_scan_prints_the_block(fake: FakeRunner, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.interfaces.test_cli import EchoInput, FakeTool

    fake.result = run_result(reports=[report(COVERAGE, tool="echo")], name="echo")
    registry = SimpleNamespace(get=lambda name: FakeTool("echo", SafetyTier.PASSIVE, EchoInput))
    monkeypatch.setattr(cli, "registry", registry)
    out = CliRunner().invoke(cli.app, ["scan", "echo", "--target", "a.test", "--progress", "off"])
    assert out.exit_code == 0, out.output
    assert "No findings in echo on s3://bucket/" in out.output and "Severity" not in out.output
    hidden = CliRunner().invoke(cli.app, ["scan", "echo", "--target", "a.test", "--progress", "off", "--no-coverage"])
    assert "No findings." in hidden.output and "objects read" not in hidden.output


def test_run_prints_the_block_and_the_run_line(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    result = run_result(reports=[report(COVERAGE, tool="dns"), report(tool="http", facts=2)], name="wf")
    outcome = SimpleNamespace(result=result, diff=None, exit_code=ExitCode.OK, report_paths=[])

    class Engine:
        def __init__(self, settings: Any, runner: Any) -> None:
            pass

        async def run_detailed(self, wf: Any, **kwargs: Any) -> Any:
            return outcome

    monkeypatch.setattr("gva.workflow.engine.WorkflowEngine", Engine)
    monkeypatch.setattr(cli, "build_runner", lambda settings: object())
    path = tmp_path / "w.yaml"
    path.write_text("version: 1\nname: wf\nsteps:\n  - {id: a, tool: dns, with: {domain: example.com}}\n")
    app = typer.Typer()
    register_run(app)

    @app.command("noop")
    def noop() -> None:
        pass

    out = CliRunner().invoke(app, ["run", str(path), "--progress", "off"])
    assert out.exit_code == 0, out.output
    assert "No findings in dns on s3://bucket/" in out.output
    assert "No findings in http on s3://bucket/: 2 facts" in out.output
    assert "run run-1: 0 findings, 0 new" in out.output
    hidden = CliRunner().invoke(app, ["run", str(path), "--progress", "off", "--no-coverage"])
    assert "objects read" not in hidden.output and "No findings." in hidden.output


def test_printer_flags_beat_settings() -> None:
    settings = Settings(coverage={"show": False, "sample_lines": 2})
    assert CoveragePrinter.from_settings(settings).show is False
    assert CoveragePrinter.from_settings(settings, flag=True).show is True
    assert CoveragePrinter.from_settings(settings, flag=True, quiet=True).show is False
    assert CoveragePrinter.from_settings(settings).samples == 2
    assert CoveragePrinter.from_settings(settings, verbose=True).samples == 5


def test_writer_flag_overrides_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GVA_COVERAGE__IN_REPORTS", "false")
    result = run_result()
    assert json.loads(get_writer("json").render(result, None))["coverage"] == []
    assert json.loads(get_writer("json", coverage=True).render(result, None))["coverage"]
