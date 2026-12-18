from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr

from gva.core.findings import ReconciliationState, Severity
from gva.errors import ConfigError, ScopeViolation, ToolUnavailable
from gva.interfaces.cli.app import ExitCode
from gva.settings import LLMMode
from gva.workflow.state import StateStore
from tests.workflow.conftest import Rig
from tests.workflow.fakes import IngestTool, ListerTool, ProbeTool, make_finding

SURFACE = [
    {"id": "subs", "tool": "lister", "with": {"domain": "${{ inputs.domain }}"}},
    {
        "id": "live",
        "tool": "probe",
        "needs": ["subs"],
        "for_each": "${{ steps.subs.output.hosts }}",
        "with": {"host": "${{ item }}"},
    },
    {"id": "score", "tool": "score", "needs": ["live"]},
]


def surface(rig: Rig, **extra: Any) -> Any:
    return rig.workflow(SURFACE, inputs={"domain": "example.com"}, **extra)


async def test_spec_flow_runs_in_dependency_order(rig: Rig) -> None:
    ListerTool.hosts = ["vuln1.example.com", "b.example.com"]
    outcome = await rig.engine().run_detailed(surface(rig), events=rig.bus)  # type: ignore[arg-type]
    started = [e.step_id for e in rig.bus.events if e.kind == "step_started"]
    assert started == ["subs", "live", "score"]
    assert outcome.steps["score"].output == {"upstream": 1}  # the score step saw the upstream finding
    assert outcome.result.kind == "workflow" and outcome.result.name == "wf"
    assert [r.tool for r in outcome.result.reports] == ["lister", "probe", "probe", "score"]
    assert rig.bus.kinds()[0] == "run_started" and rig.bus.events[-1].data == {"exit_code": 0}


async def test_independent_steps_overlap(rig: Rig) -> None:
    wf = rig.workflow([{"id": f"s{i}", "tool": "lister", "with": {"domain": "example.com"}} for i in range(3)])
    await rig.engine().run(wf)
    assert ListerTool.tracker.peak == 3


async def test_concurrency_setting_limits_overlap(rig: Rig) -> None:
    wf = rig.workflow(
        [{"id": f"s{i}", "tool": "lister", "with": {"domain": "example.com"}} for i in range(5)], concurrency=2
    )
    await rig.engine().run(wf)
    assert ListerTool.tracker.peak == 2


async def test_failed_step_skips_dependents_and_is_not_recorded(rig: Rig) -> None:
    wf = rig.workflow(
        [
            {"id": "a", "tool": "flaky", "with": {"domain": "example.com"}},
            {"id": "b", "tool": "lister", "needs": ["a"], "with": {"domain": "example.com"}},
        ]
    )
    outcome = await rig.engine().run_detailed(wf)
    assert outcome.exit_code == ExitCode.RUNTIME
    assert outcome.steps["b"].status == "skipped" and "a" in outcome.steps["b"].skipped_reason
    assert "boom" in outcome.result.errors["a"]
    assert not any(db.runs for db in rig.dbs.values())  # a half run never becomes "last run"


async def test_continue_on_error_lets_dependents_run(rig: Rig) -> None:
    wf = rig.workflow(
        [
            {"id": "a", "tool": "flaky", "continue_on_error": True, "with": {"domain": "example.com"}},
            {"id": "b", "tool": "lister", "needs": ["a"], "with": {"domain": "example.com"}},
        ]
    )
    outcome = await rig.engine().run_detailed(wf)
    assert outcome.exit_code == ExitCode.OK and outcome.steps["b"].status == "ok"
    assert "a" in outcome.result.errors  # tolerated, but still visible


async def test_when_false_skips_and_propagates(rig: Rig) -> None:
    wf = rig.workflow(
        [
            {"id": "a", "tool": "lister", "when": "${{ inputs.go }}", "with": {"domain": "example.com"}},
            {"id": "b", "tool": "lister", "needs": ["a"], "with": {"domain": "example.com"}},
        ],
        inputs={"go": "false"},
    )
    outcome = await rig.engine().run_detailed(wf)
    assert [outcome.steps[s].status for s in "ab"] == ["skipped", "skipped"]
    assert outcome.exit_code == ExitCode.OK


async def test_out_of_scope_target_is_refused_before_the_run_starts(rig: Rig) -> None:
    rig.allowed = {"example.com"}
    wf = rig.workflow([{"id": "a", "tool": "probe", "with": {"host": "evil.org"}}])
    with pytest.raises(ScopeViolation):
        await rig.engine().run_detailed(wf)
    assert ProbeTool.tracker.calls == []


async def test_static_out_of_scope_target_in_a_later_step_stops_everything(rig: Rig) -> None:
    rig.allowed = {"example.com"}
    wf = rig.workflow(
        [
            {"id": "first", "tool": "probe", "with": {"host": "example.com"}},
            {"id": "later", "tool": "probe", "with": {"host": "${{ inputs.target }}"}},
        ],
        inputs={"target": "evil.org"},
    )
    with pytest.raises(ScopeViolation):
        await rig.engine().run_detailed(wf)
    assert ProbeTool.tracker.calls == []  # not even the in-scope first step ran


async def test_dry_run_plan_checks_static_targets_too(rig: Rig) -> None:
    rig.allowed = {"example.com"}
    wf = rig.workflow([{"id": "a", "tool": "probe", "with": {"host": "evil.org"}}])
    with pytest.raises(ScopeViolation):
        rig.engine().plan(wf)
    with pytest.raises(ConfigError, match="bad inputs"):
        rig.engine().plan(rig.workflow([{"id": "a", "tool": "probe", "with": {"nope": 1}}]))


async def test_active_tool_without_primary_field_is_refused(rig: Rig) -> None:
    with pytest.raises(ScopeViolation, match="primary"):
        await rig.engine().run(rig.workflow([{"id": "a", "tool": "blind", "with": {"host": "a.example.com"}}]))


async def test_scope_violation_mid_fan_out_stops_run_with_usage(rig: Rig) -> None:
    rig.allowed = {"ok.example.com"}
    wf = rig.workflow(
        [{"id": "a", "tool": "probe", "for_each": ["ok.example.com", "evil.org"], "with": {"host": "${{ item }}"}}]
    )
    outcome = await rig.engine().run_detailed(wf)
    assert outcome.exit_code == ExitCode.USAGE


async def test_gate_uses_new_findings_only(rig: Rig) -> None:
    ListerTool.hosts = ["vuln1.example.com"]
    wf = surface(rig, report={"fail_on": "high"})
    engine = rig.engine()
    first = await engine.run_detailed(wf)
    second = await engine.run_detailed(wf)
    assert (first.exit_code, second.exit_code) == (ExitCode.FINDINGS, ExitCode.OK)
    assert len(second.diff.unchanged) == 1 and second.diff.new == []  # type: ignore[union-attr]
    ListerTool.hosts = ["b.example.com"]
    third = await engine.run_detailed(wf)
    assert len(third.diff.resolved) == 1  # type: ignore[union-attr]
    ListerTool.hosts = ["vuln2.example.com"]
    assert (await engine.run_detailed(wf)).exit_code == ExitCode.FINDINGS


async def test_fail_on_none_never_gates_and_threshold_is_respected(rig: Rig) -> None:
    ListerTool.hosts = ["vuln1.example.com"]
    assert (await rig.engine().run_detailed(surface(rig))).exit_code == ExitCode.OK
    assert (await rig.engine().run_detailed(surface(rig, report={"fail_on": "critical"}))).exit_code == ExitCode.OK


@pytest.mark.parametrize(
    "state,conflict_flag,expected",
    [
        (ReconciliationState.CONFLICT, False, ExitCode.OK),
        (ReconciliationState.CONFLICT, True, ExitCode.FINDINGS),
        (ReconciliationState.LLM_ONLY_UNVERIFIED, True, ExitCode.OK),
        (ReconciliationState.LLM_ONLY_SUPPORTED, False, ExitCode.FINDINGS),
        (ReconciliationState.DET_DISPUTED, False, ExitCode.FINDINGS),
    ],
)
async def test_gating_states(rig: Rig, state: ReconciliationState, conflict_flag: bool, expected: ExitCode) -> None:
    ListerTool.hosts = ["vuln1.example.com"]
    rig.pipeline.state = state
    wf = surface(rig, report={"fail_on": "high", "fail_on_conflict": conflict_flag})
    assert (await rig.engine().run_detailed(wf)).exit_code == expected


async def test_diff_against_none_gates_on_everything_and_has_no_diff(rig: Rig) -> None:
    ListerTool.hosts = ["vuln1.example.com"]
    wf = surface(rig, report={"fail_on": "high", "diff_against": None})
    engine = rig.engine()
    outcomes = [await engine.run_detailed(wf) for _ in range(2)]
    assert [o.exit_code for o in outcomes] == [ExitCode.FINDINGS, ExitCode.FINDINGS]
    assert outcomes[0].diff is None


async def test_reports_written_and_empty_run_is_ok(rig: Rig) -> None:
    wf = rig.workflow(
        [{"id": "a", "tool": "lister", "with": {"domain": "example.com"}}],
        report={"formats": ["json", "sarif", "json"]},
    )
    outcome = await rig.engine().run_detailed(wf)
    assert [p.suffix for p in outcome.report_paths] == [".json", ".sarif"] and all(
        p.exists() for p in outcome.report_paths
    )
    assert outcome.exit_code == ExitCode.OK


async def test_unwritable_report_dir_raises_config_error_and_records_nothing(rig: Rig, tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")
    wf = rig.workflow(
        [{"id": "a", "tool": "lister", "with": {"domain": "example.com"}}], report={"out_dir": str(blocker / "out")}
    )
    with pytest.raises(ConfigError):
        await rig.engine().run(wf)
    assert not any(db.runs for db in rig.dbs.values())


async def test_cursor_committed_only_after_clean_run(rig: Rig) -> None:
    ing = {"id": "i", "tool": "ingest", "with": {"uri": "s3://b/p"}}
    path = rig.tmp / "state.db"
    await rig.engine().run(rig.workflow([ing]))
    assert StateStore(path).get_cursor("s3://b/p") == "cursor-2"
    IngestTool.next_cursor = "cursor-3"
    bad = rig.workflow([ing, {"id": "f", "tool": "flaky", "with": {"domain": "example.com"}}])
    outcome = await rig.engine().run_detailed(bad)
    assert outcome.exit_code == ExitCode.RUNTIME
    assert StateStore(path).get_cursor("s3://b/p") == "cursor-2"  # unchanged: the run failed


async def test_cancelled_run_changes_nothing(rig: Rig) -> None:
    wf = rig.workflow(
        [
            {"id": "i", "tool": "ingest", "with": {"uri": "s3://b/p"}},
            {"id": "s", "tool": "slow", "needs": ["i"], "with": {"domain": "example.com"}},
        ]
    )
    task = asyncio.create_task(rig.engine().run(wf))
    await asyncio.sleep(0.2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert StateStore(rig.tmp / "state.db").get_cursor("s3://b/p") is None
    assert not any(db.runs for db in rig.dbs.values())


async def test_inputs_override_and_unknown_inputs_rejected(rig: Rig) -> None:
    engine = rig.engine()
    await engine.run(surface(rig), inputs={"domain": "other.example.com"})
    assert ListerTool.tracker.calls[0].domain == "other.example.com"
    with pytest.raises(ConfigError, match="unknown workflow inputs"):
        await engine.run(surface(rig), inputs={"bogus": 1})


async def test_preflight_errors_happen_before_any_tool_runs(rig: Rig) -> None:
    engine = rig.engine()
    cycle = rig.workflow(
        [
            {"id": "a", "tool": "lister", "needs": ["b"], "with": {"domain": "example.com"}},
            {"id": "b", "tool": "lister", "needs": ["a"], "with": {"domain": "example.com"}},
        ]
    )
    with pytest.raises(ConfigError, match="cycle"):
        await engine.run(cycle)
    with pytest.raises(ToolUnavailable):
        await engine.run(rig.workflow([{"id": "a", "tool": "ghost"}]))
    intrusive = rig.workflow([{"id": "a", "tool": "poke", "with": {"host": "a.example.com"}}])
    with pytest.raises(ScopeViolation):
        await engine.run(intrusive)
    await engine.run(intrusive, allow_intrusive=True)
    with pytest.raises(ConfigError):
        await engine.run(rig.workflow([{"id": "a", "tool": "lister", "with": {"domain": "${{ [[ }}"}}]))
    assert ListerTool.tracker.calls == []


async def test_run_id_is_chosen_by_caller_and_path_is_accepted(
    rig: Rig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    f = tmp_path / "w.yaml"
    f.write_text(
        "version: 1\nname: fromfile\nstate: s.db\nreport: {out_dir: o}\n"
        "steps: [{id: a, tool: lister, with: {domain: example.com}}]\n"
    )
    result = await rig.engine().run(f, run_id="api-123")
    assert result.run_id == "api-123" and result.name == "fromfile"
    assert (tmp_path / "o" / "gva-api-123.json").exists()


@pytest.mark.parametrize("line", ["state: /tmp/elsewhere.db", "report: {out_dir: ../../outside}", "scope: /etc/passwd"])
async def test_workflow_file_paths_cannot_leave_their_base(rig: Rig, tmp_path: Path, line: str) -> None:
    f = tmp_path / "w.yaml"
    f.write_text(f"version: 1\nname: x\n{line}\nsteps: [{{id: a, tool: lister, with: {{domain: example.com}}}}]\n")
    with pytest.raises(ConfigError, match="relative path"):
        await rig.engine().run(f)
    assert ListerTool.tracker.calls == []


async def test_hostile_item_text_is_data_not_an_expression(rig: Rig) -> None:
    ListerTool.hosts = ["${{ inputs.domain }}.example.com"]
    outcome = await rig.engine().run_detailed(surface(rig))
    assert ProbeTool.tracker.calls[0].host == "${{ inputs.domain }}.example.com"
    assert outcome.exit_code == ExitCode.OK


async def test_llm_failure_keeps_deterministic_findings(rig: Rig) -> None:
    ListerTool.hosts = ["vuln1.example.com"]
    rig.pipeline.fail_on_call = {1}  # the probe step's first (LLM) call
    wf = surface(rig, llm={"mode": "blind-reveal", "providers": ["claude"]}, report={"fail_on": "high"})
    outcome = await rig.engine().run_detailed(wf)
    assert outcome.exit_code == ExitCode.FINDINGS  # the vuln finding still gates
    assert [f.subject for f in outcome.result.ledger.findings] == ["vuln1.example.com"]
    assert "live[0]" in outcome.result.ledger.errors
    assert rig.pipeline.modes[2] is LLMMode.OFF  # the retry ran without the model


async def test_pipeline_failure_with_llm_off_fails_the_step(rig: Rig) -> None:
    ListerTool.hosts = ["vuln1.example.com"]
    rig.pipeline.fail_on_call = {1}
    outcome = await rig.engine().run_detailed(surface(rig, report={"fail_on": "high"}))
    assert outcome.exit_code == ExitCode.RUNTIME
    assert "deterministic findings could not be recorded" in outcome.result.errors["live"]
    assert not any(db.runs for db in rig.dbs.values())


async def test_unusable_providers_are_dropped_and_reported(rig: Rig) -> None:
    wf = surface(rig, llm={"mode": "blind-reveal", "providers": ["dead"]})
    outcome = await rig.engine().run_detailed(wf)
    assert set(rig.pipeline.modes) == {LLMMode.OFF}  # nobody left to ask, so the model is off
    assert any("provider dead" in key for key in outcome.result.ledger.errors)


async def test_expressions_only_see_steps_they_depend_on(rig: Rig) -> None:
    # With one slot, "a" finishes before "x", so "c" (which waits for "x" only) starts after "a" is
    # done. "values(@)[?a]" reads "a" without naming "steps", so it adds no dependency; "c" must
    # still not see it, or what a step reads would depend on timing.
    wf = rig.workflow(
        [
            {"id": "a", "tool": "lister", "with": {"domain": "example.com"}},
            {"id": "x", "tool": "lister", "with": {"domain": "example.com"}},
            {
                "id": "c",
                "tool": "lister",
                "needs": ["x"],
                "when": "${{ values(@)[?a] }}",
                "with": {"domain": "example.com"},
            },
        ],
        concurrency=1,
    )
    outcome = await rig.engine().run_detailed(wf)
    assert outcome.steps["a"].status == "ok" and outcome.steps["c"].status == "skipped"


def test_merge_never_lets_a_non_gating_copy_hide_a_gating_finding(rig: Rig) -> None:
    from gva.core.findings import Ledger
    from gva.workflow.engine import WorkflowEngine

    det = make_finding("probe", "h.example.com", "K", Severity.HIGH)
    conflict = make_finding("probe", "h.example.com", "K", Severity.CRITICAL, ReconciliationState.CONFLICT)
    wf = rig.workflow([{"id": "a", "tool": "lister", "with": {"domain": "example.com"}}])
    prep = rig.engine()._prepare(wf, None, False)  # type: ignore[attr-defined]
    ledgers = [Ledger(run_id="r", findings=[f], hypotheses=[], errors={}) for f in (det, conflict)]
    merged = WorkflowEngine._merge("r", ledgers, prep)  # type: ignore[attr-defined]
    assert [f.state for f in merged.findings] == [ReconciliationState.DET_ONLY]


async def test_llm_runs_once_per_step_with_chunks_not_per_item(rig: Rig) -> None:
    ListerTool.hosts = [f"h{i}.example.com" for i in range(30)]
    await rig.engine().run(surface(rig))
    # subs: 1 observation; live: 30 observations in chunks of 25 and 5; score: 1 observation
    assert rig.pipeline.chunks == [1, 25, 5, 1]


async def test_mfa_token_reaches_declaring_tools_only_and_never_leaks(rig: Rig) -> None:
    token = "123456-SECRET"
    wf = rig.workflow(
        [
            {"id": "i", "tool": "ingest", "with": {"uri": "s3://b/p"}},
            {"id": "l", "tool": "lister", "with": {"domain": "x${{ inputs.mfa_token }}"}},
        ]
    )
    outcome = await rig.engine().run_detailed(wf, inputs={"mfa_token": token}, events=rig.bus)  # type: ignore[arg-type]
    assert outcome.steps["i"].output["has_mfa"] is True
    given = IngestTool.tracker.calls[0].mfa_token
    assert isinstance(given, SecretStr) and given.get_secret_value() == token
    assert ListerTool.tracker.calls[0].domain == "x"  # expressions cannot read the token
    blob = outcome.result.model_dump_json() + "".join(e.model_dump_json() for e in rig.bus.events)
    assert token not in blob
    assert StateStore(rig.tmp / "state.db").get_cursor("s3://b/p") == "cursor-2"
    assert all(token not in p.read_text() for p in outcome.report_paths)


async def test_mfa_token_is_redacted_in_error_messages(rig: Rig) -> None:
    token = "123456-SECRET"
    wf = rig.workflow([{"id": "x", "tool": "leaky", "with": {"uri": "s3://b/p"}}])
    outcome = await rig.engine().run_detailed(wf, inputs={"mfa_token": token}, events=rig.bus)  # type: ignore[arg-type]
    assert outcome.exit_code == ExitCode.RUNTIME
    assert "[redacted]" in outcome.result.errors["x"] and token not in outcome.result.errors["x"]
    assert all(token not in e.message for e in rig.bus.events)


async def test_explicit_step_value_beats_run_mfa_token(rig: Rig) -> None:
    wf = rig.workflow([{"id": "i", "tool": "ingest", "with": {"uri": "s3://b/p", "mfa_token": "from-step"}}])
    await rig.engine().run(wf, inputs={"mfa_token": "from-run"})
    assert IngestTool.tracker.calls[0].mfa_token.get_secret_value() == "from-step"


async def test_mfa_token_may_arrive_as_secret_str_and_bad_types_are_refused(rig: Rig) -> None:
    wf = rig.workflow([{"id": "i", "tool": "ingest", "with": {"uri": "s3://b/p"}}])
    await rig.engine().run(wf, inputs={"mfa_token": SecretStr("654321")})
    assert IngestTool.tracker.calls[0].mfa_token.get_secret_value() == "654321"
    with pytest.raises(ConfigError, match="must be text"):
        await rig.engine().run(wf, inputs={"mfa_token": 654321})


async def test_hostile_input_override_is_refused(rig: Rig) -> None:
    deep: Any = "x"
    for _ in range(200):
        deep = [deep]
    with pytest.raises(ConfigError, match="nested deeper"):
        await rig.engine().run(surface(rig), inputs={"domain": deep})
