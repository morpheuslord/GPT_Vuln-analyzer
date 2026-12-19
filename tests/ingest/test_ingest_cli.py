"""``gva ingest``: option handling, secrets on the command line, exit codes and --print-policy.

The runner is replaced through ``build_runner``, so no log is read; the ingest tool itself is
tested in ``test_ingest_tool.py``.
"""

from __future__ import annotations

import json
import re
import sys
import tomllib
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import typer
import yaml
from typer.testing import CliRunner

from gva.core.evidence import Severity
from gva.core.findings import Confidence, Finding, Ledger, Origin, ReconciliationState, VerificationStatus
from gva.core.results import Diff, RunResult
from gva.core.run import RunEvent
from gva.errors import ConfigError, PromptRequired, ToolUnavailable
from gva.ingest.tool import IngestInput
from gva.interfaces.cli import app as cli
from gva.interfaces.cli import console as console_module
from gva.interfaces.cli import ingest as ingest_cli
from gva.interfaces.cli.console import Console
from gva.interfaces.cli.rules import FirstRunPrompt, RulesContext
from gva.rules.sources import SourceManager
from gva.settings import Settings

ROOT = Path(__file__).resolve().parents[2]


def finding(severity: Severity = Severity.HIGH) -> Finding:
    return Finding(
        fingerprint=Finding.make_fingerprint("ingest", "arn:aws:iam::1:user/bob", "Audit logging turned off"),
        tool="ingest",
        subject="arn:aws:iam::1:user/bob",
        title="Audit logging turned off",
        severity=severity,
        state=ReconciliationState.DET_ONLY,
        origin=Origin.DETERMINISTIC,
        rule_id="GVA-ING-002",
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


def result(findings: list[Finding] | None = None, run_id: str = "run-1") -> RunResult:
    now = datetime.now(UTC)
    return RunResult(
        run_id=run_id,
        kind="tool",
        name="ingest",
        started=now,
        finished=now,
        ledger=Ledger(run_id=run_id, findings=findings or [], hypotheses=[], errors={}),
        reports=[],
        errors={},
    )


class FakeRunner:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.outcome: Any = result()

    async def run_tool(self, name: str, inputs: Any, guard: Any, **kwargs: Any) -> RunResult:
        self.calls.append({"name": name, "inputs": inputs, "guard": guard, **kwargs})
        await kwargs["events"].publish(RunEvent(run_id="run-1", kind="stage", message="Reading as test identity"))
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


class FakeDB:
    def __init__(self, path: Path) -> None:
        self.path = path

    def diff(self, result: RunResult, previous: str | None) -> Diff:
        return Diff(new=list(result.ledger.findings), unchanged=[], resolved=[])

    def last_run_id(self, name: str, before: str | None = None) -> str | None:
        return None

    def record(self, result: RunResult) -> None:
        pass


class FakeNormaliser:
    def __init__(self, max_field: int) -> None:
        self.max_field = max_field

    def normalise(self, text: str) -> SimpleNamespace:
        return SimpleNamespace(text=re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", text))


def fake_get_writer(fmt: str) -> Any:
    if fmt not in {"json", "sarif", "markdown", "md", "html"}:
        raise ConfigError(f"unknown report format {fmt!r}")
    return SimpleNamespace(write=lambda result, diff, out_dir: out_dir / f"gva.{fmt}")


@pytest.fixture
def runner(monkeypatch: pytest.MonkeyPatch) -> FakeRunner:
    fake = FakeRunner()
    monkeypatch.setattr(ingest_cli, "build_runner", lambda settings: fake)
    monkeypatch.setattr(ingest_cli, "get_writer", fake_get_writer)
    monkeypatch.setattr(cli, "get_writer", fake_get_writer)
    monkeypatch.setattr(cli, "FindingsDB", FakeDB)
    monkeypatch.setattr(console_module, "Normaliser", FakeNormaliser)
    monkeypatch.delenv("GVA_MFA_TOKEN", raising=False)
    return fake


def invoke(*args: str, env: dict[str, str] | None = None) -> Any:
    root = typer.Typer(cls=cli.GVAGroup, rich_markup_mode=None)
    root.add_typer(ingest_cli.app, name="ingest")

    @root.command("noop")
    def noop() -> None:
        """Keeps the root a group."""

    return CliRunner().invoke(root, ["ingest", *args], env=env)


def test_runs_with_typed_inputs(runner: FakeRunner, tmp_path: Path) -> None:
    out = invoke(
        str(tmp_path),
        "--since",
        "24h",
        "--until",
        "2026-12-16T00:00:00Z",
        "--cursor",
        "AWSLogs/x.json.gz",
        "--max-objects",
        "5",
        "--max-bytes",
        "1MB",
        "--format",
        "cloudtrail",
        "--format",
        "vpc_flow",
        "--no-automap",
        "--dry-run",
        "--mfa-token",
        "123456",
    )
    assert out.exit_code == 0, out.output
    call = runner.calls[0]
    inputs = call["inputs"]
    assert call["name"] == "ingest" and isinstance(inputs, IngestInput)
    assert inputs.uri == str(tmp_path) and inputs.since == "24h" and inputs.cursor == "AWSLogs/x.json.gz"
    assert inputs.limits.max_objects == 5 and inputs.limits.max_bytes == 1_000_000
    assert inputs.formats == ["cloudtrail", "vpc_flow"] and not inputs.automap and inputs.dry_run
    assert inputs.mfa_token is not None and inputs.mfa_token.get_secret_value() == "123456"
    assert "123456" not in out.output
    assert "Reading as test identity" in out.output
    assert call["events"] is not None and call["guard"] is not None


def test_mfa_token_from_environment(runner: FakeRunner) -> None:
    out = invoke("s3://bucket/AWSLogs/", "--profile", "audit", env={"GVA_MFA_TOKEN": "654321"})
    assert out.exit_code == 0, out.output
    inputs = runner.calls[0]["inputs"]
    assert inputs.mfa_token.get_secret_value() == "654321" and inputs.profile == "audit"
    assert "654321" not in out.output


@pytest.mark.parametrize(
    "args",
    [
        ["s3://b/", "--max-bytes", "lots"],
        ["s3://b/", "--max-objects", "0"],
        ["s3://b/", "--mfa-token", "9" * 80],
        ["s3://b/\x07bell"],
    ],
)
def test_bad_options_exit_2_without_echo(runner: FakeRunner, args: list[str]) -> None:
    out = invoke(*args, env={"GVA_MFA_TOKEN": "777777"})
    assert out.exit_code == 2
    assert "invalid ingest options" in out.output
    assert "777777" not in out.output and "9" * 80 not in out.output
    assert runner.calls == []


def test_missing_uri_and_bad_report_format(runner: FakeRunner) -> None:
    out = invoke("--since", "24h")
    assert out.exit_code == 2 and "give a folder" in out.output
    out = invoke("s3://b/", "-o", "pdf")
    assert out.exit_code == 2 and "unknown report format" in out.output
    assert runner.calls == []


def test_no_arguments_prints_help(runner: FakeRunner) -> None:
    out = invoke()
    assert "Usage" in out.output and "--print-policy" in out.output
    assert runner.calls == []


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (ConfigError("bucket does not exist"), 2),
        (PromptRequired("Input needed ('MFA code') but this run is not interactive."), 2),
        (ToolUnavailable("install the ingest extra"), 2),
        (RuntimeError("boom"), 3),
    ],
)
def test_errors_map_to_exit_codes(runner: FakeRunner, error: Exception, code: int) -> None:
    runner.outcome = error
    out = invoke("s3://b/")
    assert out.exit_code == code


def test_fail_on_gates_new_findings(runner: FakeRunner, tmp_path: Path) -> None:
    runner.outcome = result([finding(Severity.HIGH)])
    assert invoke("s3://b/", "--fail-on", "high").exit_code == 1
    assert invoke("s3://b/", "--fail-on", "critical").exit_code == 0
    assert invoke("s3://b/").exit_code == 0
    out = invoke("s3://b/", "-o", "json", "--out-dir", str(tmp_path))
    assert out.exit_code == 0 and "wrote" in out.output


def test_scope_file_is_used(runner: FakeRunner, tmp_path: Path) -> None:
    out = invoke("s3://b/", "--scope", str(tmp_path / "missing.yaml"))
    assert out.exit_code == 2 and runner.calls == []


@pytest.mark.parametrize("cloud", ["aws", "gcp", "azure", "AWS"])
def test_print_policy(runner: FakeRunner, cloud: str) -> None:
    out = invoke("--print-policy", cloud)
    assert out.exit_code == 0 and runner.calls == []
    assert out.output.strip() and (
        "Statement" in out.output or "includedPermissions" in out.output or "DataActions" in out.output
    )


def test_print_policy_unknown_cloud(runner: FakeRunner) -> None:
    out = invoke("--print-policy", "oracle")
    assert out.exit_code == 2 and "--print-policy takes" in out.output


def test_policies_grant_reads_only() -> None:
    aws = json.loads(ingest_cli.policy_text("aws"))
    actions = [
        a
        for statement in aws["Statement"]
        for a in ([statement["Action"]] if isinstance(statement["Action"], str) else statement["Action"])
    ]
    assert set(actions) <= {"s3:ListBucket", "s3:GetObject", "s3:GetBucketLocation", "kms:Decrypt"}
    assert all(statement["Effect"] == "Allow" for statement in aws["Statement"])
    assert "*" not in actions and not any(a.split(":")[1].startswith(("Put", "Delete")) for a in actions)
    by_action = {statement["Action"]: statement for statement in aws["Statement"]}
    assert by_action["kms:Decrypt"]["Condition"]["StringEquals"]["kms:ViaService"].startswith("s3.")
    assert by_action["s3:ListBucket"]["Condition"]["StringLike"]["s3:prefix"] == ["<PREFIX>*"]
    gcp = yaml.safe_load(ingest_cli.policy_text("gcp"))
    assert set(gcp["includedPermissions"]) <= {"storage.buckets.get", "storage.objects.get", "storage.objects.list"}
    azure = json.loads(ingest_cli.policy_text("azure"))
    assert all(action.endswith("/read") for action in azure["Actions"] + azure["DataActions"])
    assert azure["NotActions"] == [] and azure["NotDataActions"] == []


def test_registered_through_entry_points() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert project["entry-points"]["gva.cli"]["ingest"] == "gva.interfaces.cli.ingest:app"
    assert project["entry-points"]["gva.tools"]["ingest"] == "gva.ingest.tool:IngestTool"
    assert isinstance(ingest_cli.app, typer.Typer)


# ---- rules flags, --list-rules and the first-run prompt ------------------------------------


class FakeRules:
    """Stands in for ``RuleCatalogue`` so ``--list-rules`` needs no rules on disk."""

    def describe(self) -> list[dict[str, Any]]:
        return [
            {
                "id": "GVA-ING-021",
                "title": "Brute force",
                "level": "medium",
                "source": "gva",
                "enabled": True,
                "options": {"enabled": True, "medium": 20, "window_s": 600},
            },
            {"id": "sigmahq:abc", "title": "Web shell", "level": "high", "source": "sigmahq", "enabled": False},
        ]


def test_list_rules_prints_the_catalogue(monkeypatch: pytest.MonkeyPatch, runner: FakeRunner) -> None:
    monkeypatch.setattr(RulesContext, "catalogue", lambda self, extra_dirs=None: FakeRules())
    out = invoke("--list-rules")
    assert out.exit_code == 0 and runner.calls == []
    assert "GVA-ING-021" in out.output and "sigmahq:abc" in out.output and "(off)" in out.output
    assert "medium = 20" in out.output and "enabled =" not in out.output


@pytest.mark.parametrize("flag", ["--rules-dir", "--sigma-dir"])
def test_rules_dir_and_its_old_name_both_work(runner: FakeRunner, tmp_path: Path, flag: str) -> None:
    out = invoke(str(tmp_path), flag, str(tmp_path / "mine"))
    assert out.exit_code == 0
    assert runner.calls[0]["inputs"].sigma_dirs == [tmp_path / "mine"]


def test_no_prompt_flag_is_accepted(runner: FakeRunner, tmp_path: Path) -> None:
    assert invoke(str(tmp_path), "--no-prompt").exit_code == 0


@pytest.fixture
def ask(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """A prompt wired to a temp data dir, a pretend terminal, a scripted answer and a recording updater."""
    settings = Settings(data_dir=tmp_path / "data")
    context = RulesContext(settings, Console(), show_log=False)
    state = SimpleNamespace(
        context=context, prompt=FirstRunPrompt(context), questions=[], updates=[], answer=False, tty=True
    )

    def confirm(text: str, default: bool = False) -> bool:
        state.questions.append(text)
        if isinstance(state.answer, BaseException):
            raise state.answer
        return state.answer

    monkeypatch.setattr(FirstRunPrompt, "interactive", staticmethod(lambda: state.tty))
    monkeypatch.setattr(typer, "confirm", confirm)
    monkeypatch.setattr(RulesContext, "update", lambda self, ids, latest, offline: state.updates.append(ids))
    return state


def test_prompt_asks_with_size_and_log_path(ask: SimpleNamespace) -> None:
    assert ask.prompt.offer(quiet=False, no_prompt=False) is False
    text = ask.questions[0]
    assert text.startswith("No upstream rules installed. Download SigmaHQ and OWASP CRS rules now (about ")
    assert "MB, logged to " in text and str(ask.context.log.path) in text


def test_prompt_yes_runs_the_same_update(ask: SimpleNamespace) -> None:
    ask.answer = True
    assert ask.prompt.offer(False, False) is True
    assert ask.updates == [None]
    assert not ask.prompt.marker.exists()


def test_prompt_no_is_remembered(ask: SimpleNamespace) -> None:
    assert ask.prompt.offer(False, False) is False
    assert ask.prompt.marker.is_file()
    assert ask.prompt.offer(False, False) is False
    assert len(ask.questions) == 1 and ask.updates == []


def test_prompt_interrupted_is_a_quiet_no_and_asks_again_next_time(ask: SimpleNamespace) -> None:
    ask.answer = typer.Abort()
    assert ask.prompt.offer(False, False) is False
    assert not ask.prompt.marker.exists() and ask.updates == []


@pytest.mark.parametrize(
    ("quiet", "no_prompt", "tty", "setting", "marker", "installed"),
    [
        (True, False, True, True, False, False),
        (False, True, True, True, False, False),
        (False, False, False, True, False, False),
        (False, False, True, False, False, False),
        (False, False, True, True, True, False),
        (False, False, True, True, False, True),
    ],
    ids=["quiet", "no-prompt", "not-a-tty", "setting-off", "marker", "already-installed"],
)
def test_prompt_is_not_shown(
    ask: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    quiet: bool,
    no_prompt: bool,
    tty: bool,
    setting: bool,
    marker: bool,
    installed: bool,
) -> None:
    ask.tty = tty
    ask.context.settings.rules.prompt = setting
    if marker:
        ask.prompt.marker.parent.mkdir(parents=True)
        ask.prompt.marker.write_text("declined\n")
    if installed:
        monkeypatch.setattr(SourceManager, "installed", lambda self: [object()])
    assert ask.prompt.offer(quiet, no_prompt) is False
    assert ask.questions == [] and ask.updates == []


def test_prompt_is_not_shown_in_ci(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CI", "true")
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(sys, "stdout", SimpleNamespace(isatty=lambda: True))
    assert FirstRunPrompt.interactive() is False


def test_prompt_is_not_shown_when_stdout_is_piped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(sys, "stdout", SimpleNamespace(isatty=lambda: False))
    assert FirstRunPrompt.interactive() is False
    monkeypatch.setattr(sys, "stdout", SimpleNamespace(isatty=lambda: True))
    assert FirstRunPrompt.interactive() is True


def test_ingest_cli_never_prompts_without_a_terminal(runner: FakeRunner, tmp_path: Path) -> None:
    out = invoke(str(tmp_path))
    assert out.exit_code == 0 and "No upstream rules installed" not in out.output
