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
