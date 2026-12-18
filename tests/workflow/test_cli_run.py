from __future__ import annotations

from pathlib import Path
from typing import Any, ClassVar

import pytest
import typer
from typer.testing import CliRunner

from gva.core.findings import Finding
from gva.errors import ConfigError, GVAError, ScopeViolation
from gva.interfaces.cli.run import coerce_list_inputs, normalise_formats, parse_pairs, register
from tests.workflow.conftest import Rig
from tests.workflow.fakes import ListerTool, ProbeTool


class FakeConsole:
    lines: ClassVar[list[str]] = []
    errors: ClassVar[list[str]] = []
    tables: ClassVar[list[list[Finding]]] = []

    def __init__(self, no_color: bool = False, quiet: bool = False) -> None:
        pass

    def message(self, text: str) -> None:
        FakeConsole.lines.append(text)

    def error(self, text: str) -> None:
        FakeConsole.errors.append(text)

    def finding_table(self, findings: list[Finding]) -> None:
        FakeConsole.tables.append(list(findings))


@pytest.fixture
def cli(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> Any:
    FakeConsole.lines, FakeConsole.errors, FakeConsole.tables = [], [], []
    monkeypatch.chdir(rig.tmp)  # report paths in the files are relative to the working directory
    monkeypatch.delenv("GVA_MFA_TOKEN", raising=False)
    monkeypatch.setattr("gva.workflow.engine.WorkflowEngine", lambda settings, runner: rig.engine())
    monkeypatch.setattr("gva.interfaces.cli.app.build_runner", lambda settings: object())
    monkeypatch.setattr("gva.interfaces.cli.console.Console", FakeConsole)
    app = typer.Typer()
    register(app)

    @app.command("noop")
    def noop() -> None:  # keeps `run` a named sub-command
        pass

    return lambda *args: CliRunner().invoke(app, ["run", *args])


def write(rig: Rig, body: str = "") -> Path:
    path = rig.tmp / "w.yaml"
    path.write_text(
        "version: 1\nname: cli\nstate: s.db\nreport: {out_dir: o, formats: [json]}\n"
        "inputs: {domain: example.com}\n"
        "steps:\n  - {id: subs, tool: lister, with: {domain: '${{ inputs.domain }}'}}\n"
        "  - {id: live, tool: probe, needs: [subs], for_each: '${{ steps.subs.output.hosts }}',"
        " with: {host: '${{ item }}'}}\n" + body
    )
    return path


def test_happy_path_exit_zero(rig: Rig, cli: Any) -> None:
    result = cli(str(write(rig)))
    assert result.exit_code == 0
    assert any(line.startswith("report:") for line in FakeConsole.lines)


def test_new_findings_exit_one(rig: Rig, cli: Any) -> None:
    ListerTool.hosts = ["vuln1.example.com"]
    assert cli(str(write(rig)), "--fail-on", "high").exit_code == 1
    assert cli(str(write(rig)), "--fail-on", "high").exit_code == 0  # nothing new the second time


def test_flags_override_yaml(rig: Rig, cli: Any) -> None:
    out = rig.tmp / "elsewhere"
    result = cli(str(write(rig)), "--out-dir", str(out), "-i", "domain=other.example.com")
    assert result.exit_code == 0 and out.exists()
    assert ListerTool.tracker.calls[0].domain == "other.example.com"


def test_dry_run_prints_layers_and_runs_nothing(rig: Rig, cli: Any) -> None:
    result = cli(str(write(rig)), "--dry-run")
    assert result.exit_code == 0 and FakeConsole.lines == ["layer 1: subs", "layer 2: live"]
    assert ListerTool.tracker.calls == [] and ProbeTool.tracker.calls == []


@pytest.mark.parametrize("args,error", [(["-i", "novalue"], ConfigError), (["--fail-on", "bogus"], ConfigError)])
def test_bad_flags_raise_config_error_for_main_to_map(
    rig: Rig, cli: Any, args: list[str], error: type[Exception]
) -> None:
    result = cli(str(write(rig)), *args)
    assert isinstance(result.exception, error) and result.exit_code != 0


def test_missing_file_and_bad_yaml(rig: Rig, cli: Any) -> None:
    assert isinstance(cli(str(rig.tmp / "nope.yaml")).exception, ConfigError)
    bad = rig.tmp / "bad.yaml"
    bad.write_text("version: [")
    assert isinstance(cli(str(bad)).exception, ConfigError)


def test_cycle_and_scope_problems_surface_before_running(rig: Rig, cli: Any) -> None:
    cyc = rig.tmp / "c.yaml"
    cyc.write_text(
        "version: 1\nname: c\nsteps:\n  - {id: a, tool: lister, needs: [b], with: {domain: example.com}}\n"
        "  - {id: b, tool: lister, needs: [a], with: {domain: example.com}}\n"
    )
    assert isinstance(cli(str(cyc)).exception, ConfigError)
    poke = rig.tmp / "p.yaml"
    poke.write_text("version: 1\nname: p\nsteps:\n  - {id: a, tool: poke, with: {host: a.example.com}}\n")
    assert isinstance(cli(str(poke)).exception, ScopeViolation)
    assert ListerTool.tracker.calls == []


def test_tool_crash_exits_three(rig: Rig, cli: Any) -> None:
    flaky = rig.tmp / "f.yaml"
    flaky.write_text(
        "version: 1\nname: f\nstate: s.db\nsteps:\n  - {id: a, tool: flaky, with: {domain: example.com}}\n"
    )
    result = cli(str(flaky), "--out-dir", str(rig.tmp / "o"))
    assert result.exit_code == 3 and any("boom" in line for line in FakeConsole.errors)


def test_parse_pairs_keeps_equals_in_values() -> None:
    assert parse_pairs(["a=b=c", " k = v"]) == {"a": "b=c", "k": " v"}
    assert parse_pairs(None) == {}
    with pytest.raises(ConfigError):
        parse_pairs(["=x"])
    with pytest.raises(ConfigError, match="more than once"):
        parse_pairs(["a=1", "a=2"])


def test_mfa_token_from_environment_reaches_the_engine(rig: Rig, cli: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.workflow.fakes import IngestTool

    monkeypatch.setenv("GVA_MFA_TOKEN", "778899")
    path = rig.tmp / "i.yaml"
    path.write_text(
        "version: 1\nname: i\nstate: s.db\nreport: {out_dir: o}\nsteps: [{id: i, tool: ingest, with: {uri: 's3://b/'}}]\n"
    )
    assert cli(str(path)).exit_code == 0
    assert IngestTool.tracker.calls[0].mfa_token.get_secret_value() == "778899"
    assert all("778899" not in line for line in FakeConsole.lines + FakeConsole.errors)


def test_ctrl_c_is_a_runtime_failure_not_exit_one(rig: Rig, cli: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    def interrupted(coro: Any) -> Any:
        coro.close()
        raise KeyboardInterrupt

    monkeypatch.setattr("gva.interfaces.cli.run.asyncio.run", interrupted)
    result = cli(str(write(rig)))
    assert isinstance(result.exception, GVAError) and "interrupted" in str(result.exception)


def test_absolute_paths_in_the_file_need_flags(rig: Rig, cli: Any) -> None:
    path = rig.tmp / "abs.yaml"
    path.write_text(
        f"version: 1\nname: a\nstate: {rig.tmp / 'x.db'}\n"
        "steps: [{id: a, tool: lister, with: {domain: example.com}}]\n"
    )
    assert isinstance(cli(str(path)).exception, ConfigError)
    ok = rig.tmp / "rel.yaml"
    ok.write_text("version: 1\nname: a\nsteps: [{id: a, tool: lister, with: {domain: example.com}}]\n")
    assert cli(str(ok), "--state", str(rig.tmp / "x.db"), "--out-dir", str(rig.tmp / "abs-out")).exit_code == 0
    assert (rig.tmp / "abs-out").exists()


def test_output_flag_overrides_report_formats(rig: Rig, cli: Any) -> None:
    out = rig.tmp / "o2"
    result = cli(str(write(rig)), "-o", "SARIF", "--output", "md", "-o", "sarif", "--out-dir", str(out))
    assert result.exit_code == 0
    assert sorted(p.suffix for p in out.iterdir()) == [".markdown", ".sarif"]  # the file said json; the flag wins


def test_unknown_output_format_is_config_error(rig: Rig, cli: Any) -> None:
    assert isinstance(cli(str(write(rig)), "-o", "pdf").exception, ConfigError)


def test_without_output_flag_the_file_formats_are_used(rig: Rig, cli: Any) -> None:
    out = rig.tmp / "o3"
    cli(str(write(rig)), "--out-dir", str(out))
    assert [p.suffix for p in out.iterdir()] == [".json"]


@pytest.mark.parametrize(
    "names,expected", [(["JSON", "md", "html"], ["json", "markdown", "html"]), (["md", "markdown"], ["markdown"])]
)
def test_normalise_formats(names: list[str], expected: list[str]) -> None:
    assert normalise_formats(names) == expected


def test_list_input_from_text_is_split_or_read_as_json() -> None:
    """pcap-batch's captures is a list; -i captures=a,b must reach for_each as a list."""
    declared = {"captures": ["one.pcap"], "domain": "example.com"}
    assert coerce_list_inputs(declared, {"captures": "a.pcap, b.pcap,"}) == {"captures": ["a.pcap", "b.pcap"]}
    assert coerce_list_inputs(declared, {"captures": '["a,1.pcap"]'}) == {"captures": ["a,1.pcap"]}
    assert coerce_list_inputs(declared, {"domain": "a,b"}) == {"domain": "a,b"}
    with pytest.raises(ConfigError):
        coerce_list_inputs(declared, {"captures": "[broken"})
