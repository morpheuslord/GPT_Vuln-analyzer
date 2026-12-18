from __future__ import annotations

import asyncio
from typing import Any

import pytest

from gva.errors import ConfigError, ScopeViolation, ToolUnavailable
from gva.workflow.expressions import ExpressionEvaluator
from gva.workflow.schema import Step
from gva.workflow.steps import ConcurrencyLimits, StepExecutor
from tests.workflow.fakes import FakeGuard, FakeRegistry, ListerTool, ProbeTool, SlowTool

CTX = {
    "inputs": {"domain": "example.com", "on": "false"},
    "steps": {"subs": {"output": {"hosts": ["a.example.com", "b.example.com"]}}},
}


def make_executor(
    make_context: Any, limits: ConcurrencyLimits | None = None, guard: FakeGuard | None = None, **kw: Any
) -> StepExecutor:
    sleeps: list[float] = []

    async def no_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    executor = StepExecutor(
        FakeRegistry(),
        make_context(guard or FakeGuard(None)),
        ExpressionEvaluator(),
        limits or ConcurrencyLimits(8),
        sleep=no_sleep,
        **kw,
    )
    executor.sleeps = sleeps  # type: ignore[attr-defined]
    return executor


def step(**kw: Any) -> Step:
    base: dict[str, Any] = {"id": "s", "tool": "probe", "with": {"host": "a.example.com"}}
    return Step.model_validate({**base, **kw})


async def test_single_invocation(make_context: Any) -> None:
    res = await make_executor(make_context).execute(step(), CTX)
    assert res.status == "ok" and res.output["host"] == "a.example.com"
    assert len(res.observations) == 1


@pytest.mark.parametrize(
    "when,runs",
    [
        ("${{ inputs.domain }}", True),
        ("${{ inputs.on }}", False),
        ("${{ steps.ghost.output }}", False),
        ("inputs.domain", True),
    ],
)
async def test_when(make_context: Any, when: str, runs: bool) -> None:
    res = await make_executor(make_context).execute(step(when=when), CTX)
    assert res.status == ("ok" if runs else "skipped")
    assert bool(ProbeTool.tracker.calls) is runs


async def test_fan_out_keeps_order(make_context: Any) -> None:
    res = await make_executor(make_context).execute(
        step(for_each="${{ steps.subs.output.hosts }}", **{"with": {"host": "${{ item }}"}}), CTX
    )
    assert [o["host"] for o in res.output] == ["a.example.com", "b.example.com"]


@pytest.mark.parametrize("value", [None, []])
async def test_empty_or_null_list_is_ok_and_empty(make_context: Any, value: Any) -> None:
    res = await make_executor(make_context).execute(
        step(for_each=value if value is not None else "${{ steps.ghost.output }}"), CTX
    )
    assert res.status == "ok" and res.output == [] and ProbeTool.tracker.calls == []


@pytest.mark.parametrize("expr", ["${{ inputs.domain }}", "${{ steps.subs.output }}"])
async def test_non_list_for_each_is_config_error(make_context: Any, expr: str) -> None:
    with pytest.raises(ConfigError, match="for_each"):
        await make_executor(make_context).execute(step(for_each=expr), CTX)


async def test_out_of_scope_item_is_refused_others_run(make_context: Any) -> None:
    guard = FakeGuard(None, allowed={"a.example.com"})
    res = await make_executor(make_context, guard=guard).execute(
        step(
            for_each=["a.example.com", "evil.org", "a.example.com"],
            continue_on_error=True,
            **{"with": {"host": "${{ item }}"}},
        ),
        CTX,
    )
    assert res.status == "ok"
    assert [type(e) for e in res.errors] == [ScopeViolation]
    assert len(ProbeTool.tracker.calls) == 2  # evil.org never reached collect


async def test_scope_refusal_fails_step_without_continue(make_context: Any) -> None:
    res = await make_executor(make_context, guard=FakeGuard(None, allowed=set())).execute(step(), CTX)
    assert res.status == "failed" and isinstance(res.errors[0], ScopeViolation)
    assert res.items[0].attempts == 0 and ProbeTool.tracker.calls == []


async def test_scope_refusal_is_never_retried(make_context: Any) -> None:
    ex = make_executor(make_context, guard=FakeGuard(None, allowed=set()))
    res = await ex.execute(step(retries=5), CTX)
    assert res.items[0].attempts == 0 and ex.sleeps == []  # type: ignore[attr-defined]


async def test_passive_tool_primary_field_is_not_a_scope_target(make_context: Any) -> None:
    guard = FakeGuard(None, allowed=set())
    res = await make_executor(make_context, guard=guard).execute(
        step(tool="lister", **{"with": {"domain": "not-in-scope.test"}}), CTX
    )
    assert res.status == "ok" and guard.targets == []


async def test_max_hosts_refuses_wide_active_fan_out(make_context: Any) -> None:
    ex = make_executor(make_context, max_items=2)
    with pytest.raises(ScopeViolation, match="at most 2"):
        await ex.execute(step(for_each=["a.example.com"] * 3, **{"with": {"host": "${{ item }}"}}), CTX)
    assert ProbeTool.tracker.calls == []


async def test_retry_succeeds_on_third_attempt_with_backoff(make_context: Any) -> None:
    ex = make_executor(make_context)
    res = await ex.execute(step(tool="flaky", retries=2, **{"with": {"domain": "example.com"}}), CTX)
    assert res.status == "ok" and res.items[0].attempts == 3
    assert ex.sleeps == [0.5, 1.0]  # type: ignore[attr-defined]


async def test_retries_exhausted_fails(make_context: Any) -> None:
    res = await make_executor(make_context).execute(
        step(tool="flaky", retries=1, **{"with": {"domain": "example.com"}}), CTX
    )
    assert res.status == "failed" and "boom" in str(res.errors[0]) and res.items[0].attempts == 2


async def test_timeout_is_an_error_and_is_retried(make_context: Any) -> None:
    res = await make_executor(make_context).execute(
        step(tool="slow", timeout=0.01, retries=1, **{"with": {"domain": "example.com"}}), CTX
    )
    assert res.status == "failed" and isinstance(res.errors[0], TimeoutError)
    assert len(SlowTool.tracker.calls) == 2


async def test_continue_on_error_keeps_step_ok(make_context: Any) -> None:
    res = await make_executor(make_context).execute(
        step(tool="flaky", continue_on_error=True, **{"with": {"domain": "example.com"}}), CTX
    )
    assert res.status == "ok" and res.output is None and len(res.errors) == 1


async def test_bad_inputs_are_config_errors_not_retried(make_context: Any) -> None:
    res = await make_executor(make_context).execute(step(retries=3, **{"with": {"nope": 1}}), CTX)
    assert res.status == "failed" and isinstance(res.errors[0], ConfigError) and res.items[0].attempts == 0


async def test_unknown_tool_raises_tool_unavailable(make_context: Any) -> None:
    with pytest.raises(ToolUnavailable):
        await make_executor(make_context).execute(step(tool="ghost"), CTX)


async def test_global_limit_respected(make_context: Any) -> None:
    ex = make_executor(make_context, limits=ConcurrencyLimits(3))
    await ex.execute(step(for_each=[f"h{i}.example.com" for i in range(30)], **{"with": {"host": "${{ item }}"}}), CTX)
    assert ProbeTool.tracker.peak == 3 and len(ProbeTool.tracker.calls) == 30


async def test_per_tool_limit_respected(make_context: Any) -> None:
    ex = make_executor(make_context, limits=ConcurrencyLimits(10, {"probe": 2}))
    await ex.execute(step(for_each=[f"h{i}.example.com" for i in range(20)], **{"with": {"host": "${{ item }}"}}), CTX)
    assert ProbeTool.tracker.peak == 2


async def test_five_thousand_passive_items_complete(make_context: Any) -> None:
    ListerTool.hosts = ["x"]
    ex = make_executor(make_context, limits=ConcurrencyLimits(50))
    res = await ex.execute(
        step(tool="lister", for_each=[f"d{i}.example.com" for i in range(5000)], **{"with": {"domain": "${{ item }}"}}),
        CTX,
    )
    assert res.status == "ok" and len(res.output) == 5000


async def test_cancellation_stops_workers(make_context: Any) -> None:
    ex = make_executor(make_context)
    task = asyncio.create_task(ex.execute(step(tool="slow", **{"with": {"domain": "example.com"}}), CTX))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


# --- target checks: lists, host:port, missing primary, per-run host budget -------------------------


def real_guard(**limits: Any) -> Any:
    from gva.scope import Limits, Scope, ScopeGuard, ScopeRules

    scope = Scope(
        allow=ScopeRules(domains=["example.com", "*.example.com"], cidrs=["192.0.2.0/28"]),
        limits=Limits(**limits),
    )
    return ScopeGuard(scope)


def checker_and_tool(name: str, **limits: Any) -> tuple[Any, Any]:
    from gva.workflow.steps import TargetChecker

    guard = real_guard(**limits)
    return TargetChecker(guard, guard.limits.max_hosts), FakeRegistry().get(name)


def test_list_primary_checks_every_target() -> None:
    from tests.workflow.fakes import TargetsIn

    checker, tool = checker_and_tool("multi")
    checker.check(tool, TargetsIn(targets=["a.example.com", "192.0.2.1"]))
    with pytest.raises(ScopeViolation):
        checker.check(tool, TargetsIn(targets=["a.example.com", "evil.org"]))
    with pytest.raises(ScopeViolation, match="no target"):
        checker.check(tool, TargetsIn(targets=[]))


@pytest.mark.parametrize(
    "target,ok",
    [
        ("a.example.com:443", True),
        ("https://a.example.com/x", True),
        ("evil.org:443", False),
        ("a.example.com:99999", False),
        ("[2001:db8::1]:443", False),
        ("a.example.com\x00", False),
        ("", False),
    ],
)
def test_host_port_and_url_targets(target: str, ok: bool) -> None:
    from tests.workflow.fakes import HostIn

    checker, tool = checker_and_tool("probe")
    if ok:
        checker.check(tool, HostIn(host=target))
    else:
        with pytest.raises(ScopeViolation):
            checker.check(tool, HostIn(host=target))


def test_active_tool_without_primary_field_is_refused() -> None:
    from tests.workflow.fakes import NoPrimaryIn

    checker, tool = checker_and_tool("blind")
    with pytest.raises(ScopeViolation, match="primary"):
        checker.check(tool, NoPrimaryIn(host="a.example.com"))


def test_host_budget_counts_distinct_targets_across_steps() -> None:
    from tests.workflow.fakes import HostIn, TargetsIn

    checker, probe = checker_and_tool("probe", max_hosts=2)
    checker.check(probe, HostIn(host="a.example.com"))
    checker.check(probe, HostIn(host="A.example.com"))  # same host, not counted twice
    checker.check(probe, HostIn(host="b.example.com"))
    with pytest.raises(ScopeViolation, match="at most 2"):
        checker.check(probe, HostIn(host="c.example.com"))
    checker.check(probe, HostIn(host="c.example.com"), count=False)  # a dry check never spends budget
    multi = FakeRegistry().get("multi")
    with pytest.raises(ScopeViolation, match="at most 2"):
        checker.check(multi, TargetsIn(targets=["192.0.2.0/30"]))  # a CIDR counts every address


async def test_run_level_budget_applies_inside_a_fan_out(make_context: Any) -> None:
    ex = make_executor(make_context, max_items=2, guard=FakeGuard(None))
    res = await ex.execute(step(for_each=["a.example.com", "b.example.com"], **{"with": {"host": "${{ item }}"}}), CTX)
    assert res.status == "ok"
    more = await ex.execute(step(for_each=["c.example.com"], **{"with": {"host": "${{ item }}"}}), CTX)
    assert more.status == "failed" and isinstance(more.errors[0], ScopeViolation)


async def test_secret_goes_in_as_secret_str_only_where_typed_so(make_context: Any) -> None:
    from pydantic import SecretStr

    from tests.workflow.fakes import IngestTool, LeakyTool

    ex = make_executor(make_context, secrets={"mfa_token": "123456"})
    await ex.execute(step(tool="ingest", **{"with": {"uri": "s3://b/"}}), CTX)
    assert isinstance(IngestTool.tracker.calls[0].mfa_token, SecretStr)
    res = await ex.execute(step(tool="leaky", **{"with": {"uri": "s3://b/"}}), CTX)
    assert "123456" in str(res.errors[0])  # a plain str field gets the text; the engine redacts it later
    assert LeakyTool.spec.input_model.model_fields["mfa_token"].annotation is not SecretStr
