"""CLI tests. Runner, registry, scope, store and report writers are owned by other tasks, so
the CLI is tested through ``build_runner`` and the small local fakes below."""

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, ClassVar

import pytest
from pydantic import BaseModel, Field, SecretStr
from typer.testing import CliRunner

from gva.core.evidence import Severity
from gva.core.findings import (
    Confidence,
    Finding,
    Ledger,
    Origin,
    ReconciliationState,
    VerificationStatus,
)
from gva.core.results import Diff, RunResult
from gva.core.tool import ToolSpec
from gva.errors import ConfigError, PromptRequired, ProviderError, ScopeViolation, ToolUnavailable
from gva.interfaces.cli import app as cli
from gva.interfaces.cli import console as console_module
from gva.scope import SafetyTier

ESC = "\x1b"


class EchoInput(BaseModel):
    host: str = Field(json_schema_extra={"primary": True})
    note: str = ""


class NoPrimaryInput(BaseModel):
    value: str = ""


class FileInput(BaseModel):
    path: Path = Field(json_schema_extra={"primary": True})


class TokenInput(BaseModel):
    token: SecretStr = Field(json_schema_extra={"primary": True})


class ListInput(BaseModel):
    targets: list[str] = Field(json_schema_extra={"primary": True})
    extra: list[str] | None = None


def make_finding(subject: str = "a.test", title: str = "Open thing", severity: Severity = Severity.HIGH) -> Finding:
    return Finding(
        fingerprint=Finding.make_fingerprint("echo", subject, title),
        tool="echo",
        subject=subject,
        title=title,
        severity=severity,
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


def make_result(findings: list[Finding], run_id: str = "run-1", errors: dict[str, str] | None = None) -> RunResult:
    now = datetime.now(UTC)
    return RunResult(
        run_id=run_id,
        kind="tool",
        name="echo",
        started=now,
        finished=now,
        ledger=Ledger(run_id=run_id, findings=findings, hypotheses=[], errors=errors or {}),
        reports=[],
        errors={},
    )


class FakeTool:
    def __init__(self, name: str, tier: SafetyTier, model: type[BaseModel], consumes: bool = False) -> None:
        self.spec = ToolSpec(name=name, summary="x", tier=tier, input_model=model, consumes_findings=consumes)


class FakeRegistry:
    def __init__(self) -> None:
        self.tools = {
            "echo": FakeTool("echo", SafetyTier.PASSIVE, EchoInput),
            "noprimary": FakeTool("noprimary", SafetyTier.SAFE_ACTIVE, NoPrimaryInput),
            "localfile": FakeTool("localfile", SafetyTier.PASSIVE, FileInput),
            "token": FakeTool("token", SafetyTier.PASSIVE, TokenInput),
            "activefile": FakeTool("activefile", SafetyTier.SAFE_ACTIVE, FileInput),
            "multi": FakeTool("multi", SafetyTier.PASSIVE, ListInput),
            "probe": FakeTool("probe", SafetyTier.SAFE_ACTIVE, EchoInput),
        }
        self.broken = {"brokentool": "No module named 'nope'"}

    def names(self) -> list[str]:
        return sorted([*self.tools, *self.broken])

    def status(self) -> dict[str, str]:
        return {**dict.fromkeys(self.tools, "ok"), **self.broken}

    def get(self, name: str) -> FakeTool:
        if name in self.tools:
            return self.tools[name]
        raise ToolUnavailable(self.broken.get(name, f"unknown tool {name!r}"))

    def load_entry_points(self) -> None:
        pass


class FakeRunner:
    """Stands in for ``Runner``. ``script`` decides what a run returns or raises."""

    def __init__(self, script: Any) -> None:
        self.script = script
        self.calls: list[dict[str, Any]] = []

    async def run_tool(self, name: str, inputs: Any, guard: Any, **kwargs: Any) -> RunResult:
        self.calls.append({"name": name, "inputs": inputs, "guard": guard, **kwargs})
        return self.script(self.calls[-1])


class FakeGuard:
    def __init__(self, scope: Any, allow_intrusive_flag: bool = False) -> None:
        self.scope = scope

    def check_target(self, target: str) -> SimpleNamespace:
        if target in self.scope["denied"] or target not in self.scope["allowed"]:
            raise ScopeViolation(f"{target} is outside the scope")
        return SimpleNamespace(kind="domain", value=target)


class FakeScope:
    @classmethod
    def from_file(cls, path: Path) -> dict[str, set[str]]:
        if not path.exists():
            raise ConfigError(f"scope file not found: {path}")
        data = json.loads(path.read_text())
        return {"allowed": set(data["allow"]), "denied": set(data.get("deny", []))}

    @classmethod
    def single_target(cls, target: str) -> dict[str, set[str]]:
        return {"allowed": {target}, "denied": set()}

    @classmethod
    def passive_only(cls) -> dict[str, set[str]]:
        return {"allowed": set(), "denied": set()}


class FakeDB:
    """In-memory findings history shared by path, like the real SQLite file would be."""

    stores: ClassVar[dict[str, dict[str, Any]]] = {}

    def __init__(self, path: Path) -> None:
        self.runs = self.stores.setdefault(str(path), {"order": [], "results": {}})

    def record(self, result: RunResult) -> None:
        self.runs["order"].append((result.run_id, result.name))
        self.runs["results"][result.run_id] = result

    def last_run_id(self, name: str, before: str | None = None) -> str | None:
        ids = [rid for rid, n in self.runs["order"] if n == name]
        if before is not None and before in ids:
            ids = ids[: ids.index(before)]
        return ids[-1] if ids else None

    def load(self, run_id: str) -> list[Finding]:
        result = self.runs["results"].get(run_id)
        return list(result.ledger.findings) if result else []

    def diff(self, result: RunResult, previous_run_id: str | None) -> Diff:
        old = {f.fingerprint: f for f in self.load(previous_run_id)} if previous_run_id else {}
        now = {f.fingerprint: f for f in result.ledger.findings}
        return Diff(
            new=[f for k, f in now.items() if k not in old],
            unchanged=[f for k, f in now.items() if k in old],
            resolved=[f for k, f in old.items() if k not in now],
        )


class FakeWriter:
    def __init__(self, fmt: str) -> None:
        self.fmt = fmt

    def write(self, result: RunResult, diff: Diff | None, out_dir: Path) -> Path:
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"gva-{result.run_id}.{self.fmt}"
        path.write_text(result.model_dump_json())
        return path


def fake_get_writer(fmt: str) -> FakeWriter:
    if fmt.lower() not in {"json", "sarif", "markdown", "md", "html"}:
        raise ConfigError(f"unknown report format {fmt!r}")
    return FakeWriter(fmt.lower())


class FakeNormaliser:
    """Strips ANSI escapes the way the real Normaliser does, without depending on Task 6."""

    def __init__(self, max_field: int) -> None:
        self.max_field = max_field

    def normalise(self, text: str) -> SimpleNamespace:
        return SimpleNamespace(text=re.sub(r"\x1b(\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)|.)", "", text))


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> SimpleNamespace:
    """Patch every collaborator owned by another task; the scripted runner is replaceable per test."""
    FakeDB.stores = {}
    state = SimpleNamespace(runner=FakeRunner(lambda call: make_result([make_finding()])), tmp=tmp_path)
    monkeypatch.setattr(cli, "registry", FakeRegistry())
    monkeypatch.setattr(cli, "Scope", FakeScope)
    monkeypatch.setattr(cli, "ScopeGuard", FakeGuard)
    monkeypatch.setattr(cli, "FindingsDB", FakeDB)
    monkeypatch.setattr(cli, "get_writer", fake_get_writer)
    monkeypatch.setattr(console_module, "Normaliser", FakeNormaliser)
    monkeypatch.setattr(cli, "build_runner", lambda settings: state.runner)
    monkeypatch.setenv("GVA_STATE_PATH", str(tmp_path / "state.db"))
    return state


def invoke(*args: str) -> Any:
    return CliRunner().invoke(cli.app, list(args))


def set_script(env: SimpleNamespace, script: Any) -> FakeRunner:
    env.runner = FakeRunner(script)
    return env.runner


def test_version() -> None:
    result = invoke("--version")
    assert result.exit_code == 0
    assert result.output.startswith("gva ")


def test_no_args_shows_help() -> None:
    assert "scan" in invoke().output


def test_tools_lists_status(env: SimpleNamespace) -> None:
    result = invoke("tools")
    assert result.exit_code == 0
    assert re.search(r"echo\s+passive\s+ok", result.output)
    assert re.search(r"brokentool\s+unknown\s+unavailable: No module named", result.output)


def test_scan_writes_reports_and_exits_ok(env: SimpleNamespace) -> None:
    out = env.tmp / "reports"
    result = invoke("scan", "echo", "--target", "a.test", "-o", "json", "-o", "md", "--out-dir", str(out))
    assert result.exit_code == 0, result.output
    assert (out / "gva-run-1.json").exists()
    assert (out / "gva-run-1.md").exists()
    assert "Open thing" in result.output
    call = env.runner.calls[0]
    assert call["inputs"] == {"host": "a.test"}
    assert call["interactive"] is False


def test_scan_passes_inputs_providers_and_mode(env: SimpleNamespace) -> None:
    result = invoke(
        "scan",
        "echo",
        "-i",
        "host=a.test",
        "-i",
        "note=has=equals",
        "--providers",
        "openai, claude",
        "--llm-mode",
        "off",
    )
    assert result.exit_code == 0, result.output
    call = env.runner.calls[0]
    assert call["inputs"] == {"host": "a.test", "note": "has=equals"}
    assert call["providers"] == ["openai", "claude"]
    assert call["llm_mode"].value == "off"


def test_scan_list_primary_takes_a_single_target(env: SimpleNamespace) -> None:
    """A list-typed primary input (geo's targets) accepts --target as a one-item list."""
    result = invoke("scan", "multi", "--target", "a.test")
    assert result.exit_code == 0, result.output
    assert env.runner.calls[0]["inputs"] == {"targets": ["a.test"]}


def test_scan_list_inputs_split_on_commas_or_read_json(env: SimpleNamespace) -> None:
    result = invoke("scan", "multi", "-i", "targets=a.test", "-i", 'extra=["x", "y"]')
    assert result.exit_code == 0, result.output
    assert env.runner.calls[0]["inputs"] == {"targets": ["a.test"], "extra": ["x", "y"]}
    result = invoke("scan", "multi", "-i", "targets=a.test", "-i", "extra=x, y,")
    assert env.runner.calls[1]["inputs"]["extra"] == ["x", "y"]


def test_scan_list_input_bad_json_usage_error(env: SimpleNamespace) -> None:
    result = invoke("scan", "multi", "-i", "targets=[oops")
    assert result.exit_code == 2
    assert not env.runner.calls


def test_scan_passive_tool_takes_a_file_path_target(env: SimpleNamespace) -> None:
    """A passive tool's --target may be a file (logs, pcap, hashes); it is not scope-checked."""
    log_file = env.tmp / "auth.log"
    log_file.write_text("x\n")
    result = invoke("scan", "echo", "--target", str(log_file))
    assert result.exit_code == 0, result.output
    assert env.runner.calls[0]["inputs"] == {"host": str(log_file)}


def test_scan_passive_tool_takes_a_token_target(env: SimpleNamespace) -> None:
    """A JWT is not a host; a passive tool gets it without a scope check."""
    token = "eyJhbGciOiJub25lIn0." + "a" * 80 + "."
    result = invoke("scan", "echo", "--target", token)
    assert result.exit_code == 0, result.output


def test_scan_several_targets_need_a_scope_file(env: SimpleNamespace) -> None:
    result = invoke("scan", "multi", "--target", "a.test,b.test")
    assert result.exit_code == 2
    assert not env.runner.calls


def test_scan_fail_on_returns_findings_code(env: SimpleNamespace) -> None:
    result = invoke("scan", "echo", "--target", "a.test", "--fail-on", "high")
    assert result.exit_code == 1


def test_scan_fail_on_above_severity_is_ok(env: SimpleNamespace) -> None:
    assert invoke("scan", "echo", "--target", "a.test", "--fail-on", "critical").exit_code == 0


def test_scan_without_fail_on_never_gates(env: SimpleNamespace) -> None:
    assert invoke("scan", "echo", "--target", "a.test").exit_code == 0


def test_scan_second_run_only_new_findings_gate(env: SimpleNamespace) -> None:
    ids = iter(["run-1", "run-2", "run-3"])
    sets = iter([[make_finding()], [make_finding()], [make_finding(), make_finding("b.test")]])
    set_script(env, lambda call: make_result(next(sets), run_id=next(ids)))
    args = ("scan", "echo", "--target", "a.test", "--fail-on", "high")
    assert invoke(*args).exit_code == 1  # first run: everything is new
    assert invoke(*args).exit_code == 0  # same finding again: nothing new
    assert invoke(*args).exit_code == 1  # a genuinely new finding trips it again


def test_scan_unknown_tool_usage_error(env: SimpleNamespace) -> None:
    result = invoke("scan", "nope", "--target", "a.test")
    assert result.exit_code == 2
    assert "unknown tool" in result.output


def test_scan_broken_tool_shows_reason(env: SimpleNamespace) -> None:
    result = invoke("scan", "brokentool", "--target", "a.test")
    assert result.exit_code == 2
    assert "No module named" in result.output


def test_scan_scope_violation_usage_error(env: SimpleNamespace) -> None:
    scope = env.tmp / "scope.json"
    scope.write_text(json.dumps({"allow": ["a.test"]}))
    result = invoke("scan", "echo", "--target", "evil.test", "--scope", str(scope))
    assert result.exit_code == 2
    assert "outside the scope" in result.output
    assert env.runner.calls == []


def test_scan_missing_scope_file_usage_error(env: SimpleNamespace) -> None:
    assert invoke("scan", "echo", "--target", "a.test", "--scope", str(env.tmp / "missing.json")).exit_code == 2


@pytest.mark.parametrize("pair", ["novalue", "=x", "", "  =x"])
def test_scan_bad_input_pair_usage_error(env: SimpleNamespace, pair: str) -> None:
    result = invoke("scan", "echo", "-i", pair)
    assert result.exit_code == 2
    assert "KEY=VALUE" in result.output


def test_scan_duplicate_input_usage_error(env: SimpleNamespace) -> None:
    assert invoke("scan", "echo", "-i", "host=a", "-i", "host=b").exit_code == 2


@pytest.mark.parametrize(("tool", "value"), [("localfile", "/tmp/capture.pcap"), ("token", "eyJ.secret.sig")])
def test_scan_target_of_a_passive_local_input_is_not_a_scope(env: SimpleNamespace, tool: str, value: str) -> None:
    # A capture, log folder or token given with --target is the tool's input, not a host: no scope is built
    # from it and it is never checked (or echoed back) as a network target.
    result = invoke("scan", tool, "--target", value)
    assert result.exit_code == 0, result.output
    call = env.runner.calls[0]
    assert next(iter(call["inputs"].values())) == value
    assert call["guard"].scope == FakeScope.passive_only()


def test_scan_target_of_an_active_tool_still_builds_a_scope(env: SimpleNamespace) -> None:
    assert invoke("scan", "activefile", "--target", "a.test").exit_code == 0
    assert env.runner.calls[0]["guard"].scope == {"allowed": {"a.test"}, "denied": set()}


def test_scan_target_and_input_conflict(env: SimpleNamespace) -> None:
    assert invoke("scan", "echo", "--target", "a.test", "-i", "host=b.test").exit_code == 2


def test_scan_target_without_primary_field(env: SimpleNamespace) -> None:
    result = invoke("scan", "noprimary", "--target", "a.test")
    assert result.exit_code == 2
    assert "primary" in result.output


def test_scan_bad_severity_usage_error(env: SimpleNamespace) -> None:
    assert invoke("scan", "echo", "--target", "a.test", "--fail-on", "scary").exit_code == 2


def test_scan_unknown_report_format_fails_before_running(env: SimpleNamespace) -> None:
    result = invoke("scan", "echo", "--target", "a.test", "-o", "pdf")
    assert result.exit_code == 2
    assert env.runner.calls == []


def test_scan_findings_file_for_tool_that_does_not_consume(env: SimpleNamespace) -> None:
    path = env.tmp / "f.json"
    path.write_text("{}")
    assert invoke("scan", "echo", "--target", "a.test", "--findings", str(path)).exit_code == 2


def test_scan_runtime_error_exit_code(env: SimpleNamespace) -> None:
    def boom(call: dict[str, Any]) -> RunResult:
        raise ProviderError("provider exploded")

    set_script(env, boom)
    result = invoke("scan", "echo", "--target", "a.test")
    assert result.exit_code == 3
    assert "provider exploded" in result.output


def test_scan_exit_code_with_failing_provider(env: SimpleNamespace) -> None:
    low = make_finding(severity=Severity.LOW)
    set_script(env, lambda call: make_result([low], errors={"openai": "429 rate limited"}))
    result = invoke("scan", "echo", "--target", "a.test", "--fail-on", "critical")
    assert result.exit_code == 0
    assert "openai: 429 rate limited" in result.output
    assert "Open thing" in result.output  # deterministic findings still shown


def test_failing_provider_does_not_hide_gating_findings(env: SimpleNamespace) -> None:
    set_script(env, lambda call: make_result([make_finding()], errors={"openai": "timeout"}))
    assert invoke("scan", "echo", "--target", "a.test", "--fail-on", "high").exit_code == 1


def test_unexpected_exception_is_runtime_error_without_traceback(env: SimpleNamespace) -> None:
    def bug(call: dict[str, Any]) -> RunResult:
        raise RuntimeError("kaboom")

    set_script(env, bug)
    result = invoke("scan", "echo", "--target", "a.test")
    assert result.exit_code == 3
    assert "unexpected RuntimeError: kaboom" in result.output
    assert "Traceback" not in result.output


def test_non_tty_prompt_fails_fast(env: SimpleNamespace) -> None:
    def asks(call: dict[str, Any]) -> RunResult:
        if not call["interactive"]:
            raise PromptRequired("an MFA code is needed but stdin is not a terminal")
        return make_result([])

    set_script(env, asks)
    result = invoke("scan", "echo", "--target", "a.test")
    assert result.exit_code == 2
    assert "MFA code" in result.output


def test_interactive_only_with_tty(env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "sys", SimpleNamespace(stdin=SimpleNamespace(isatty=lambda: True)))
    invoke("scan", "echo", "--target", "a.test")
    assert env.runner.calls[0]["interactive"] is True


def test_rich_markup_in_title_printed_literally(env: SimpleNamespace) -> None:
    set_script(env, lambda call: make_result([make_finding(title="[bold red]x[/]")]))
    result = invoke("scan", "echo", "--target", "a.test")
    assert "[bold red]x[/]" in result.output


def test_rich_markup_in_error_printed_literally(env: SimpleNamespace) -> None:
    set_script(env, lambda call: make_result([], errors={"[red]p[/]": "[link=http://evil]x[/link]"}))
    assert "[red]p[/]: [link=http://evil]x[/link]" in invoke("scan", "echo", "--target", "a.test").output


def test_ansi_in_title_stripped(env: SimpleNamespace) -> None:
    set_script(env, lambda call: make_result([make_finding(title=f"{ESC}[31mred{ESC}[0m {ESC}]0;pwned\x07title")]))
    result = invoke("scan", "echo", "--target", "a.test")
    assert ESC not in result.output
    assert "\x07" not in result.output
    assert "red title" in result.output


def test_quiet_prints_only_errors(env: SimpleNamespace) -> None:
    set_script(env, lambda call: make_result([make_finding()], errors={"openai": "boom"}))
    result = invoke("scan", "echo", "--target", "a.test", "--quiet")
    assert "Open thing" not in result.output
    assert "openai: boom" in result.output


def test_empty_result_still_ok(env: SimpleNamespace) -> None:
    set_script(env, lambda call: make_result([]))
    assert invoke("scan", "echo", "--target", "a.test", "--fail-on", "info").exit_code == 0


def test_absurd_target_is_scope_error_not_crash(env: SimpleNamespace) -> None:
    # An active tool's target is always scope-checked; a passive tool's junk goes to input validation.
    result = invoke("scan", "probe", "--target", "a.test\x00" + "A" * 10_000, "--scope", str(_scope(env, ["a.test"])))
    assert result.exit_code == 2


def _scope(env: SimpleNamespace, allow: list[str], deny: list[str] | None = None) -> Path:
    path = env.tmp / "scope.json"
    path.write_text(json.dumps({"allow": allow, "deny": deny or []}))
    return path


def test_scope_check_command(env: SimpleNamespace) -> None:
    scope = _scope(env, ["a.test"])
    ok = invoke("scope", "check", "a.test", "--scope", str(scope))
    assert ok.exit_code == 0
    assert "in scope" in ok.output
    bad = invoke("scope", "check", "b.test", "--scope", str(scope))
    assert bad.exit_code == 2
    assert "outside the scope" in bad.output


def test_scope_check_deny_beats_allow(env: SimpleNamespace) -> None:
    assert invoke("scope", "check", "a.test", "--scope", str(_scope(env, ["a.test"], ["a.test"]))).exit_code == 2


def test_scope_check_requires_scope_option(env: SimpleNamespace) -> None:
    assert invoke("scope", "check", "a.test").exit_code == 2


def test_findings_diff_command(env: SimpleNamespace) -> None:
    ids = iter(["run-1", "run-2"])
    sets = iter([[make_finding(), make_finding("gone.test")], [make_finding(), make_finding("new.test")]])
    set_script(env, lambda call: make_result(next(sets), run_id=next(ids)))
    invoke("scan", "echo", "--target", "a.test")
    invoke("scan", "echo", "--target", "a.test")
    result = invoke("findings", "diff", "--run", "run-2")
    assert result.exit_code == 0, result.output
    assert re.search(r"new: 1", result.output)
    assert re.search(r"unchanged: 1", result.output)
    assert re.search(r"resolved: 1", result.output)
    assert "gone.test" in result.output
    assert "new.test" in result.output


def test_findings_diff_unknown_run_usage_error(env: SimpleNamespace) -> None:
    result = invoke("findings", "diff", "--run", "nope")
    assert result.exit_code == 2
    assert "nope" in result.output


def test_findings_diff_first_run_everything_new(env: SimpleNamespace) -> None:
    invoke("scan", "echo", "--target", "a.test")
    assert "new: 1" in invoke("findings", "diff", "--run", "run-1").output


def test_build_runner_returns_runner(monkeypatch: pytest.MonkeyPatch) -> None:
    made: list[tuple[Any, Any]] = []

    class Spy:
        def __init__(self, settings: Any, registry: Any) -> None:
            made.append((settings, registry))

    monkeypatch.setattr(cli, "Runner", Spy)
    monkeypatch.setattr(cli, "registry", "REG")
    settings = object()
    assert isinstance(cli.build_runner(settings), Spy)  # type: ignore[arg-type]
    assert made == [(settings, "REG")]


def test_main_loads_plugins_and_skips_broken_ones(monkeypatch: pytest.MonkeyPatch, env: SimpleNamespace) -> None:
    import typer

    good = typer.Typer()

    @good.command("hello")
    def hello() -> None:
        typer.echo("hello")

    def register(app: typer.Typer) -> None:
        app.command("extra")(lambda: None)

    class EP:
        def __init__(self, name: str, obj: Any) -> None:
            self.name, self.obj = name, obj

        def load(self) -> Any:
            if isinstance(self.obj, Exception):
                raise self.obj
            return self.obj

    eps = [EP("good", good), EP("reg", register), EP("bad", ImportError("no textual"))]
    monkeypatch.setattr(cli, "entry_points", lambda group: eps)
    monkeypatch.setattr(cli, "app", typer.Typer(cls=cli.GVAGroup))
    monkeypatch.setattr(cli.sys, "argv", ["gva", "good", "hello"])
    with pytest.raises(SystemExit) as stop:
        cli.main()
    assert stop.value.code == 0


def _two_runs(env: SimpleNamespace) -> None:
    ids = iter(["run-1", "run-2"])
    low = make_finding("low.test", severity=Severity.LOW)
    unverified = make_finding("u.test").model_copy(update={"state": ReconciliationState.LLM_ONLY_UNVERIFIED})
    set_script(env, lambda call: make_result([make_finding(), low, unverified], run_id=next(ids)))
    invoke("scan", "echo", "--target", "a.test")


def test_findings_list_all(env: SimpleNamespace) -> None:
    _two_runs(env)
    result = invoke("findings", "list", "--run", "run-1")
    assert result.exit_code == 0
    assert "3 findings" in result.output


def test_findings_list_filters(env: SimpleNamespace) -> None:
    _two_runs(env)
    high = invoke("findings", "list", "--run", "run-1", "--min-severity", "high")
    assert "2 findings" in high.output
    assert "low.test" not in high.output
    unverified = invoke("findings", "list", "--run", "run-1", "--status", "LLM_ONLY_UNVERIFIED")
    assert "1 findings" in unverified.output
    assert "u.test" in unverified.output


def test_findings_list_bad_inputs(env: SimpleNamespace) -> None:
    _two_runs(env)
    assert invoke("findings", "list", "--run", "run-1", "--min-severity", "scary").exit_code == 2
    assert invoke("findings", "list", "--run", "run-1", "--status", "BOGUS").exit_code == 2
    assert invoke("findings", "list", "--run", "missing").exit_code == 2


def test_findings_list_filter_matching_nothing(env: SimpleNamespace) -> None:
    _two_runs(env)
    result = invoke("findings", "list", "--run", "run-1", "--min-severity", "critical")
    assert result.exit_code == 0
    assert "0 findings" in result.output


def test_report_renders_stored_run(env: SimpleNamespace) -> None:
    _two_runs(env)
    out = env.tmp / "again"
    result = invoke("report", "--run", "run-1", "-o", "html", "-o", "sarif", "--out-dir", str(out))
    assert result.exit_code == 0, result.output
    assert (out / "gva-run-1.html").exists()
    assert (out / "gva-run-1.sarif").exists()


def test_report_defaults_to_json(env: SimpleNamespace) -> None:
    _two_runs(env)
    out = env.tmp / "dflt"
    assert invoke("report", "--run", "run-1", "--out-dir", str(out)).exit_code == 0
    assert (out / "gva-run-1.json").exists()


def test_report_bad_format_and_unknown_run(env: SimpleNamespace) -> None:
    _two_runs(env)
    assert invoke("report", "--run", "run-1", "-o", "pdf").exit_code == 2
    assert invoke("report", "--run", "missing").exit_code == 2


class ProgressRunner(FakeRunner):
    """A runner that reports progress on the run's bus, the way the real Runner and tools do."""

    async def run_tool(self, name: str, inputs: Any, guard: Any, **kwargs: Any) -> RunResult:
        from gva.core.progress import ProgressReporter
        from gva.core.run import RunEvent

        bus = kwargs["events"]
        await bus.publish(RunEvent(run_id="run-1", kind="run_started", message=name))
        reporter = ProgressReporter(bus, "run-1", min_interval=0.0)
        await reporter.stage(f"{name}: collecting", stage="D")
        async with reporter.task("hosts", 2, "hosts") as task:
            await task.advance(item=f"{ESC}[31mevil.a.test")
            await task.advance(item="[bold]b.test")
        await reporter.warning("c.test timed out")
        await bus.publish(RunEvent(run_id="run-1", kind="run_finished", message=name))
        return await super().run_tool(name, inputs, guard, **kwargs)


def _progress_scan(env: SimpleNamespace, *flags: str) -> Any:
    FakeDB.stores = {}  # every run starts from the same history, so stdout is comparable
    env.runner = ProgressRunner(lambda call: make_result([make_finding()]))
    return invoke("scan", "echo", "--target", "a.test", *flags)


def test_scan_progress_goes_to_stderr_and_stdout_is_unchanged(env: SimpleNamespace) -> None:
    quiet_progress = _progress_scan(env, "--progress", "off")
    shown = _progress_scan(env, "--progress", "plain")
    assert shown.exit_code == 0, shown.output
    assert shown.stdout == quiet_progress.stdout
    assert "Open thing" in shown.stdout
    err = shown.stderr
    assert "echo: collecting" in err
    assert "hosts: 0 hosts of 2 hosts (0%)" in err
    assert "hosts: done, 2 hosts" in err
    assert "warning: c.test timed out" in err
    assert "finished echo in" in err
    assert ESC not in err
    assert "collecting" not in shown.stdout


def test_scan_progress_auto_is_plain_when_not_a_terminal(env: SimpleNamespace) -> None:
    result = _progress_scan(env)
    assert result.exit_code == 0, result.output
    assert "hosts: done, 2 hosts" in result.stderr
    assert ESC not in result.stderr


@pytest.mark.parametrize("flags", [("--progress", "off"), ("--quiet",), ("--quiet", "--progress", "plain", "-v")])
def test_scan_progress_off_or_quiet_prints_none(env: SimpleNamespace, flags: tuple[str, ...]) -> None:
    result = _progress_scan(env, *flags)
    assert result.exit_code == 0, result.output
    assert "collecting" not in result.output
    assert "hosts" not in result.output


def test_scan_progress_mode_from_env(env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GVA_PROGRESS__MODE", "off")
    assert "collecting" not in _progress_scan(env).stderr
    assert "collecting" in _progress_scan(env, "--progress", "plain").stderr  # the flag beats settings


def test_scan_verbose_shows_findings_and_logs_then_cleans_up(env: SimpleNamespace) -> None:
    class FindingRunner(ProgressRunner):
        async def run_tool(self, name: str, inputs: Any, guard: Any, **kwargs: Any) -> RunResult:
            from gva.core.run import RunEvent

            logging.getLogger("gva.tools.echo").info("looked up %s", "a.test")
            await kwargs["events"].publish(
                RunEvent(
                    run_id="run-1",
                    kind="finding",
                    message="Open thing",
                    data={"finding": {"severity": "high", "subject": "a.test"}},
                )
            )
            return await super().run_tool(name, inputs, guard, **kwargs)

    gva_log = logging.getLogger("gva")
    handlers, level = list(gva_log.handlers), gva_log.level
    FakeDB.stores = {}
    env.runner = FindingRunner(lambda call: make_result([make_finding()]))
    plain = invoke("scan", "echo", "--target", "a.test", "--progress", "plain")
    assert "finding HIGH" not in plain.stderr
    assert "looked up" not in plain.stderr
    verbose = invoke("scan", "echo", "--target", "a.test", "--progress", "plain", "-v")
    assert verbose.exit_code == 0, verbose.output
    assert "finding HIGH a.test: Open thing" in verbose.stderr
    assert verbose.stderr.count("info gva.tools.echo: looked up a.test") == 1
    assert "looked up" not in verbose.stdout
    assert gva_log.handlers == handlers
    assert gva_log.level == level


def test_progress_options_on_every_long_command_without_short_option_clashes() -> None:
    import typer

    from gva.interfaces.cli import ingest, intel
    from gva.interfaces.cli import run as run_cli

    root = typer.Typer(rich_markup_mode=None)
    root.command("scan")(cli.scan_command)
    root.add_typer(ingest.app, name="ingest")
    root.add_typer(intel.app, name="intel")
    run_cli.register(root)
    group: Any = typer.main.get_command(root)
    ctx = group.context_class(group)

    def command(*path: str) -> Any:
        found = group
        for name in path:
            found = found.get_command(ctx, name)
            assert found is not None, path
        return found

    for path in (("scan",), ("ingest",), ("run",), ("intel", "update")):
        opts = [opt for param in command(*path).params for opt in param.opts + param.secondary_opts]
        assert "--progress" in opts, path
        assert "--verbose" in opts, path
        assert opts.count("-v") == 1, path
        assert len(opts) == len(set(opts)), (path, sorted(o for o in opts if opts.count(o) > 1))
