"""``gva scan score --cve`` and ``--run``: how CVE ids and stored findings reach a tool."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import BaseModel, Field
from typer.testing import CliRunner

from gva.core.evidence import Severity
from gva.core.findings import Confidence, Finding, Ledger, Origin, ReconciliationState, VerificationStatus
from gva.core.results import RunResult
from gva.core.tool import ToolSpec
from gva.errors import ToolUnavailable
from gva.interfaces.cli import app as cli
from gva.scope import SafetyTier
from gva.store.findings_db import FindingsDB
from gva.tools.scoring.correlate import CorrelateTool
from gva.tools.scoring.tool import ScoreTool


class HostInput(BaseModel):
    host: str = Field(json_schema_extra={"primary": True})


class HostTool:
    spec = ToolSpec(name="hostonly", summary="x", tier=SafetyTier.PASSIVE, input_model=HostInput)


class Registry:
    def __init__(self) -> None:
        self.tools: dict[str, Any] = {"score": ScoreTool, "correlate": CorrelateTool, "hostonly": HostTool}

    def get(self, name: str) -> Any:
        if name not in self.tools:
            raise ToolUnavailable(f"unknown tool {name!r}")
        return self.tools[name]


def make_finding(subject: str, rule_id: str = "HTTP-CSP-MISSING") -> Finding:
    return Finding(
        fingerprint=Finding.make_fingerprint("http", subject, rule_id),
        tool="http",
        subject=subject,
        title="Something",
        severity=Severity.MEDIUM,
        state=ReconciliationState.DET_ONLY,
        origin=Origin.DETERMINISTIC,
        rule_id=rule_id,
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


def make_result(run_id: str, name: str, findings: list[Finding]) -> RunResult:
    now = datetime.now(UTC)
    return RunResult(
        run_id=run_id,
        kind="tool",
        name=name,
        started=now,
        finished=now,
        ledger=Ledger(run_id=run_id, findings=findings, hypotheses=[], errors={}),
        reports=[],
        errors={},
    )


class Runner:
    """Records what the CLI hands over instead of running a tool."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    async def run_tool(self, name: str, inputs: Any, guard: Any, **kwargs: Any) -> RunResult:
        self.calls.append({"name": name, "inputs": inputs, **kwargs})
        return make_result(f"out-{len(self.calls)}", name, [])


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> SimpleNamespace:
    runner = Runner()
    monkeypatch.setattr(cli, "registry", Registry())
    monkeypatch.setattr(cli, "build_runner", lambda settings: runner)
    return SimpleNamespace(runner=runner, state=tmp_path / "state.db", tmp=tmp_path)


def scan(env: SimpleNamespace, *args: str) -> Any:
    return CliRunner().invoke(cli.app, ["scan", *args, "--state", str(env.state)])


def test_cve_flags_fill_the_cves_input(env: SimpleNamespace) -> None:
    result = scan(env, "score", "--cve", "CVE-2021-44228", "--cve", "cve-2022-0001, CVE-2020-0002")
    assert result.exit_code == 0, result.output
    assert env.runner.calls[0]["inputs"] == {"cves": ["CVE-2021-44228", "cve-2022-0001", "CVE-2020-0002"]}
    assert env.runner.calls[0]["findings_input"] is None


def test_run_flag_loads_the_stored_findings(env: SimpleNamespace) -> None:
    stored = [make_finding("https://a.example.com/"), make_finding("https://b.example.com/")]
    FindingsDB(env.state).record(make_result("run-1", "http", stored))
    result = scan(env, "correlate", "--run", "run-1")
    assert result.exit_code == 0, result.output
    handed = env.runner.calls[0]["findings_input"]
    assert sorted(f.fingerprint for f in handed.findings) == sorted(f.fingerprint for f in stored)


def test_run_and_cve_together_for_score(env: SimpleNamespace) -> None:
    FindingsDB(env.state).record(make_result("run-1", "http", [make_finding("a.example.com")]))
    result = scan(env, "score", "--run", "run-1", "--cve", "CVE-2021-44228")
    assert result.exit_code == 0, result.output
    call = env.runner.calls[0]
    assert call["inputs"] == {"cves": ["CVE-2021-44228"]} and len(call["findings_input"].findings) == 1


def test_unknown_run_is_a_usage_error(env: SimpleNamespace) -> None:
    FindingsDB(env.state).record(make_result("run-1", "http", []))
    result = scan(env, "score", "--run", "run-2'; DROP TABLE runs;--")
    assert result.exit_code == 2 and "no run" in result.output
    assert env.runner.calls == []


def test_run_without_a_database_is_a_usage_error_and_creates_nothing(env: SimpleNamespace) -> None:
    result = scan(env, "score", "--run", "run-1")
    assert result.exit_code == 2 and "no findings database" in result.output
    assert not env.state.exists()


def test_findings_file_and_run_conflict(env: SimpleNamespace) -> None:
    findings = env.tmp / "f.json"
    findings.write_text('{"findings": []}', encoding="utf-8")
    result = scan(env, "score", "--findings", str(findings), "--run", "run-1")
    assert result.exit_code == 2 and "not both" in result.output


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["hostonly", "--run", "run-1"], "does not take --run"),
        (["hostonly", "--cve", "CVE-2021-44228"], "does not take --cve"),
        (["score", "--target", "CVE-2021-44228", "--cve", "CVE-2022-0001"], "both set"),
        (["score", "-i", "cves=CVE-2021-44228", "--cve", "CVE-2022-0001"], "both set"),
    ],
)
def test_flags_refused_where_they_do_not_apply(env: SimpleNamespace, args: list[str], message: str) -> None:
    result = scan(env, *args)
    assert result.exit_code == 2 and message in result.output
    assert env.runner.calls == []
