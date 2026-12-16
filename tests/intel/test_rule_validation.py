"""Rule validators: structural checks, missing binaries and fake binaries."""

import stat
from pathlib import Path

import pytest

from gva.intel.rules import (
    RuleValidator,
    RuleValidators,
    SigmaValidator,
    SuricataValidator,
    ValidationLevel,
    YaraValidator,
)

SIGMA_OK = "title: t\nlogsource:\n  category: webserver\ndetection:\n  selection:\n    a: b\n  condition: selection\n"
SURICATA_OK = 'alert http any any -> any any (msg:"x"; content:"|41|"; sid:1000001; rev:1;)\n'
YARA_OK = 'rule r\n{\n    strings:\n        $a = "x}" ascii\n    condition:\n        any of them\n}\n'


def fake_binary(directory: Path, name: str, script: str) -> None:
    path = directory / name
    path.write_text("#!/bin/sh\n" + script)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


@pytest.fixture
def no_binaries(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    empty = tmp_path / "empty-bin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    return empty


def test_structural_catches_bad_yaml_and_unbalanced_yara() -> None:
    assert SigmaValidator().structural("a: [unclosed") == ["not valid YAML"]
    assert SigmaValidator().structural("- a\n- b") == ["a Sigma rule must be a YAML mapping"]
    assert "missing key: detection" in SigmaValidator().structural("title: t\nlogsource: {}\n")
    assert YaraValidator().structural('rule r { strings: $a = "x condition: any of them }')
    assert YaraValidator().structural("rule r { condition: true ")
    assert YaraValidator().structural("no rule here")
    assert SuricataValidator().structural("alert tcp any any")
    assert SuricataValidator().structural('alert tcp any any -> any any (msg:"x";)') == ["rule 1: missing sid"]


def test_valid_samples_pass_structure() -> None:
    assert SigmaValidator().structural(SIGMA_OK) == []
    assert SuricataValidator().structural(SURICATA_OK) == []
    assert YaraValidator().structural(YARA_OK) == []


@pytest.mark.parametrize(("kind", "text"), [("sigma", SIGMA_OK), ("suricata", SURICATA_OK), ("yara", YARA_OK)])
def test_binary_missing_reports_structural_level_and_unavailable(kind: str, text: str, no_binaries: Path) -> None:
    result = RuleValidators.for_kind(kind).validate(text)
    assert result.ok and result.level is ValidationLevel.STRUCTURAL
    assert result.unavailable and "not installed" in result.unavailable and result.validator is None


def test_structural_failure_is_level_none_and_never_runs_binary(no_binaries: Path) -> None:
    fake_binary(no_binaries, "sigma", "echo ran > ran.txt\nexit 0\n")
    result = SigmaValidator().validate("not: a rule")
    assert not result.ok and result.level is ValidationLevel.NONE
    assert not (no_binaries / "ran.txt").exists()


def test_binary_present_reaches_syntax_level(no_binaries: Path) -> None:
    fake_binary(no_binaries, "sigma", "exit 0\n")
    result = SigmaValidator().validate(SIGMA_OK)
    assert result.ok and result.level is ValidationLevel.SYNTAX and result.validator == "sigma"


def test_binary_failure_keeps_structural_level_with_message(no_binaries: Path) -> None:
    fake_binary(no_binaries, "yara", "echo 'syntax error line 3' >&2\nexit 1\n")
    result = YaraValidator().validate(YARA_OK)
    assert not result.ok and result.level is ValidationLevel.STRUCTURAL
    assert "syntax error line 3" in result.messages[0]


def test_suricata_gets_a_config_and_rule_file(no_binaries: Path) -> None:
    fake_binary(no_binaries, "suricata", 'test -f "$3" && test -f "$5"\n')
    result = SuricataValidator().validate(SURICATA_OK)
    assert result.ok and result.level is ValidationLevel.SYNTAX


def test_binary_timeout_reports_failure(no_binaries: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_binary(no_binaries, "yara", "while :; do :; done\n")
    monkeypatch.setattr(RuleValidator, "timeout", 0.3)
    result = YaraValidator().validate(YARA_OK)
    assert not result.ok and result.messages == ["validator timed out"]


def test_binary_stdout_truncated(no_binaries: Path) -> None:
    fake_binary(no_binaries, "sigma", "i=0\nwhile [ $i -lt 3000 ]; do printf xxxxxxxxxx; i=$((i+1)); done\nexit 0\n")
    result = SigmaValidator().validate(SIGMA_OK)
    assert result.ok and len(result.messages[0]) == 2000


def test_validator_runs_in_private_dir_with_minimal_env(no_binaries: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECRET_TOKEN", "hunter2")
    fake_binary(no_binaries, "sigma", 'echo "$SECRET_TOKEN|$PWD"\nexit 0\n')
    out = SigmaValidator().validate(SIGMA_OK).messages[0]
    assert "hunter2" not in out and "gva-rule-" in out


@pytest.mark.parametrize("text", ["", "   ", "x" * 60_000, None])
def test_empty_oversized_and_non_string_rules_rejected(text) -> None:  # type: ignore[no-untyped-def]
    result = SigmaValidator().validate(text)
    assert not result.ok and result.level is ValidationLevel.NONE


def test_unknown_kind_rejected() -> None:
    with pytest.raises(ValueError):
        RuleValidators.for_kind("snort")


@pytest.mark.skipif(__import__("shutil").which("yara") is None, reason="yara not installed")
def test_real_yara_compiles_rendered_rule() -> None:
    from gva.tools.scoring.rules import RuleRenderer, YaraDraft

    text = RuleRenderer().render(YaraDraft(name="gva_probe", strings={"a": "needle"})).text
    result = YaraValidator().validate(text)
    assert result.ok and result.level is ValidationLevel.SYNTAX
