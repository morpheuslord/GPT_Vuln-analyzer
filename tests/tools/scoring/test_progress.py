"""Live progress from score and correlate: findings counted N of M, intel lookups, never a subject."""

from __future__ import annotations

from pathlib import Path

import pytest

from gva.core.findings import FindingSet, ReconciliationState
from gva.core.run import RunContext
from gva.intel.store import IntelStore
from gva.scope import Scope, ScopeGuard
from gva.settings import LLMMode, ProgressSettings, Settings
from gva.tools.scoring.correlate import CorrelateInput, CorrelateTool
from gva.tools.scoring.tool import ScoreInput, ScoreTool
from tests.intel.conftest import load_all
from tests.tools.progress_recorder import ProgressRecorder
from tests.tools.scoring import test_correlate, test_score_tool

LOG4J = test_score_tool.LOG4J
UNKNOWN = "CVE-2099-0001"
SECRET_SUBJECT = "https://app.example.com/reset?token=s3cr3t-value"


@pytest.fixture
def intel_dir(tmp_path: Path) -> Path:
    store = load_all(IntelStore.open(tmp_path / "intel.db"))
    store.close()
    return tmp_path


def context(data_dir: Path, recorder: ProgressRecorder, findings: FindingSet | None = None) -> RunContext:
    return RunContext(
        run_id="r1",
        # No throttling, so every item shows up in the recorded events.
        settings=Settings(data_dir=data_dir, progress=ProgressSettings(event_interval=0.0)),
        guard=ScopeGuard(Scope.passive_only()),
        llm_mode=LLMMode.OFF,
        providers=[],
        events=recorder.bus,
        findings_input=findings,
    )


async def test_score_counts_findings_and_intel_lookups(intel_dir: Path) -> None:
    findings = FindingSet(
        findings=[
            test_score_tool.finding(subject=SECRET_SUBJECT, cves=[LOG4J, UNKNOWN]),
            test_score_tool.finding(subject="10.0.0.5:443", rule_id="NMAP-SVC", cves=[LOG4J], tool="nmap"),
            test_score_tool.finding(subject="b.example.com", rule_id="HTTP-HSTS-MISSING"),
        ]
    )
    recorder = ProgressRecorder()
    inputs = ScoreInput(cves=[LOG4J], cpes=["cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"])
    raw = await ScoreTool().collect(inputs, context(intel_dir, recorder, findings))
    stages = recorder.stages()
    assert stages[0] == "score: 4 items to score, 1 CPEs to match"
    assert stages[1] == "score: reading intel snapshot intel.db"
    scored = recorder.final("findings")
    assert scored["current"] == scored["total"] == 4 and scored["unit"] == "findings"
    lookups = recorder.final("intel lookups")
    assert lookups["current"] == lookups["total"] == 2  # each distinct CVE once
    assert recorder.events_message("intel lookups") == "1 known"
    cpes = recorder.final("CPE matches")
    assert cpes["current"] == cpes["total"] == 1
    assert sorted(raw.data["records"]) == [LOG4J, UNKNOWN]
    assert "s3cr3t" not in recorder.text() and "10.0.0.5" not in recorder.text()


async def test_score_without_intel_warns(tmp_path: Path) -> None:
    recorder = ProgressRecorder()
    raw = await ScoreTool().collect(ScoreInput(cves=[LOG4J]), context(tmp_path, recorder))
    assert raw.data["intel_available"] is False
    assert any(w.startswith("score: no usable intel snapshot") for w in recorder.warnings())
    assert "intel lookups" not in recorder.tasks()


async def test_score_progress_does_not_change_the_observation(intel_dir: Path) -> None:
    inputs = ScoreInput(cves=[LOG4J, UNKNOWN])
    loud = await ScoreTool().collect(inputs, context(intel_dir, ProgressRecorder()))
    quiet = await ScoreTool().collect(inputs, test_score_tool.context(intel_dir))
    assert loud.data == quiet.data and list(loud.data["records"]) == list(quiet.data["records"])


async def test_correlate_counts_findings(tmp_path: Path) -> None:
    findings = [
        test_correlate.finding(SECRET_SUBJECT, "HTTP-CSP-MISSING"),
        test_correlate.finding("app.example.com", None),
        test_correlate.finding("app.example.com", "TLS-OLD", tool="tls", state=ReconciliationState.LLM_ONLY_UNVERIFIED),
    ]
    recorder = ProgressRecorder()
    ctx = context(tmp_path, recorder)
    raw = await CorrelateTool().collect(CorrelateInput(findings=FindingSet(findings=findings)), ctx)
    stages = recorder.stages()
    assert stages[0] == "correlate: loading correlation rules from the shipped rules"
    assert stages[1].startswith("correlate: reading 3 findings for ")
    final = recorder.final("findings")
    assert final["current"] == final["total"] == 3
    assert recorder.events_message("findings") == "1 kept, 2 without a rule id or unverified"
    assert raw.data["skipped"] == 2
    items = [u["item"] for u in recorder.updates("findings") if u["item"]]
    assert items == ["http:HTTP-CSP-MISSING", "http:no rule", "tls:TLS-OLD"]
    assert "s3cr3t" not in recorder.text()
