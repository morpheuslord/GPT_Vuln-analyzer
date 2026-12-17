from pathlib import Path

import pytest

from gva.errors import ConfigError
from gva.scope import Scope
from gva.workflow.schema import Workflow

SPEC_EXAMPLE = """
version: 1
name: external-attack-surface
scope: ./scope.yaml
llm: { mode: blind-reveal, providers: [claude, openai] }
inputs:
  domain: example.com
steps:
  - id: subs
    tool: subdomains
    with: { domain: "${{ inputs.domain }}", sources: [wordlist, crtsh] }
  - id: live
    tool: dns
    needs: [subs]
    for_each: "${{ steps.subs.output.hosts }}"
    with: { name: "${{ item }}" }
    llm: off
  - id: score
    tool: score
    needs: [live]
report:
  formats: [sarif, md, json]
  out_dir: ./gva-report
  diff_against: last_run
  fail_on: high
state: ./.gva/state.db
"""


def test_parses_spec_example_and_resolves_paths(tmp_path: Path) -> None:
    wf = Workflow.from_yaml(SPEC_EXAMPLE, base_dir=tmp_path)
    assert wf.scope == tmp_path / "scope.yaml"
    assert wf.state == tmp_path / ".gva/state.db"
    assert wf.report.formats == ["sarif", "markdown", "json"]
    assert wf.steps[1].llm is not None and wf.steps[1].llm.mode == "off"


def test_inline_scope_accepted() -> None:
    wf = Workflow.from_yaml(
        "version: 1\nname: x\nscope: {allow: {domains: [example.com]}}\nsteps: [{id: a, tool: t}]\n"
    )
    assert isinstance(wf.scope, Scope)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "- a\n- b\n",
        "just a string",
        "version: 1\nname: x\nsteps: []\n",
        "version: 2\nname: x\nsteps: [{id: a, tool: t}]\n",
        "version: 1\nname: x\nbogus: 1\nsteps: [{id: a, tool: t}]\n",
        "version: 1\nname: x\nsteps: [{id: a, tool: t}, {id: a, tool: t}]\n",
        "version: 1\nname: x\nsteps: [{id: a-b, tool: t}]\n",
        "version: 1\nname: x\nsteps: [{id: a, tool: t, retries: -1}]\n",
        "version: 1\nname: x\nsteps: [{id: a, tool: t, timeout: 0}]\n",
        "version: 1\nname: x\nsteps: [{id: a, tool: t, needs: [nope]}]\n",
        "version: 1\nname: x\nsteps: [{id: a, tool: t}]\ntool_concurrency: {t: 0}\n",
        "version: 1\nname: x\nsteps: [{id: a, tool: t}]\nreport: {fail_on: bogus}\n",
        "version: 1\nname: [unclosed\n",
        "!!python/object/apply:os.system ['id']",
    ],
)
def test_bad_documents_raise_config_error(text: str) -> None:
    with pytest.raises(ConfigError):
        Workflow.from_yaml(text)


def test_from_file_missing_binary_and_huge(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        Workflow.from_file(tmp_path / "nope.yaml")
    binary = tmp_path / "b.yaml"
    binary.write_bytes(b"\xff\xfe\x00bad")
    with pytest.raises(ConfigError):
        Workflow.from_file(binary)
    huge = tmp_path / "h.yaml"
    huge.write_text("# " + "x" * (1024 * 1024 + 10))
    with pytest.raises(ConfigError):
        Workflow.from_file(huge)


def test_from_file_resolves_relative_to_file(tmp_path: Path) -> None:
    f = tmp_path / "w.yaml"
    f.write_text(SPEC_EXAMPLE)
    assert Workflow.from_file(f).scope == tmp_path.resolve() / "scope.yaml"


def test_yaml_alias_bomb_is_refused_quickly() -> None:
    import time

    lines = ["version: 1", "name: bomb", "a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
    for level in range(1, 9):
        refs = ", ".join([f"*a{level - 1}"] * 10)
        lines.append(f"a{level}: &a{level} [{refs}]")
    bomb = "\n".join(lines) + "\ninputs: {big: *a8}\nsteps: [{id: a, tool: t}]\n"
    started = time.perf_counter()
    with pytest.raises(ConfigError, match="more than"):
        Workflow.from_yaml(bomb)
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize("depth", [100, 5000])
def test_deep_nesting_is_refused(depth: int) -> None:
    text = "version: 1\nname: deep\ninputs: {x: " + "[" * depth + "]" * depth + "}\nsteps: [{id: a, tool: t}]\n"
    with pytest.raises(ConfigError):
        Workflow.from_yaml(text)


@pytest.mark.parametrize(
    "line",
    [
        "scope: /etc/passwd",
        "scope: ../../secrets/scope.yaml",
        "state: /var/lib/gva/state.db",
        "state: a/../../b.db",
        "report: {out_dir: /etc/cron.d}",
        "report: {out_dir: ../up}",
    ],
)
def test_paths_in_yaml_must_stay_relative_and_inside(line: str, tmp_path: Path) -> None:
    text = f"version: 1\nname: x\n{line}\nsteps: [{{id: a, tool: t}}]\n"
    with pytest.raises(ConfigError, match="relative path"):
        Workflow.from_yaml(text, base_dir=tmp_path)


def test_relative_paths_and_inline_scope_are_fine(tmp_path: Path) -> None:
    text = "version: 1\nname: x\nstate: .gva/s.db\nreport: {out_dir: out/reports}\nsteps: [{id: a, tool: t}]\n"
    wf = Workflow.from_yaml(text, base_dir=tmp_path)
    assert wf.state == tmp_path / ".gva/s.db" and wf.report.out_dir == Path("out/reports")


def test_oversized_text_is_refused_before_parsing() -> None:
    with pytest.raises(ConfigError, match="larger than"):
        Workflow.from_yaml("# " + "x" * (1024 * 1024 + 10))


def test_validation_errors_do_not_echo_values() -> None:
    with pytest.raises(ConfigError) as info:
        Workflow.from_yaml("version: 1\nname: x\nsteps: [{id: a, tool: t, retries: 'hunter2-secret'}]\n")
    assert "hunter2-secret" not in str(info.value)
