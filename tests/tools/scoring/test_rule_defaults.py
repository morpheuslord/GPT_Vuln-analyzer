"""Scoring defaults for findings without a CVE: precedence, the shipped table and bad files."""

from __future__ import annotations

import tomllib
from importlib.resources import files
from pathlib import Path

import pytest

from gva.errors import ConfigError
from gva.intel.cvss import CvssScorer
from gva.intel.ssvc import Automatable, TechnicalImpact
from gva.tools.scoring.rule_defaults import CWE_SHAPE, RuleScoring

CUSTOM = """
[generic]
automatable = "no"

[cwe."CWE-79"]
technical_impact = "partial"
automatable = "yes"
cvss4_vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N"

[rule."XSS-1"]
cwe = "CWE-79"
technical_impact = "total"
"""


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "defaults.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_rule_defaults_precedence_rule_then_cwe_then_generic(tmp_path: Path) -> None:
    scoring = RuleScoring.load(write(tmp_path, CUSTOM))
    merged = scoring.lookup("XSS-1", None)
    assert merged.source == "rule"
    assert merged.technical_impact is TechnicalImpact.TOTAL  # the rule wins over its CWE
    assert merged.automatable is Automatable.YES  # filled from the CWE the rule names
    assert merged.cwe == "CWE-79"
    assert merged.origins == {"cwe": "rule", "technical_impact": "rule", "automatable": "cwe", "cvss4_vector": "cwe"}

    by_cwe = scoring.lookup("UNKNOWN-RULE", "cwe-79")
    assert by_cwe.source == "cwe"
    assert by_cwe.technical_impact is TechnicalImpact.PARTIAL
    assert by_cwe.cwe == "CWE-79"

    generic = scoring.lookup(None, None)
    assert generic.source == "generic"
    assert generic.automatable is Automatable.NO
    assert generic.technical_impact is None and generic.exploitation is None
    assert generic.cwe is None


def test_finding_cwe_kept_when_no_table_entry(tmp_path: Path) -> None:
    scoring = RuleScoring.load(write(tmp_path, CUSTOM))
    assert scoring.lookup("NOPE", "CWE-1234").cwe == "CWE-1234"
    # A malformed CWE from a finding is never passed on.
    assert scoring.lookup("NOPE", "CWE-12; DROP").cwe is None
    assert scoring.lookup("NOPE", "").cwe is None


def test_defaults_file_valid() -> None:
    """Every shipped CWE id has the right shape and every shipped CVSS 4.0 vector scores in code."""
    raw = tomllib.loads(files("gva.tools.scoring").joinpath("rule_defaults.toml").read_text(encoding="utf-8"))
    scoring = RuleScoring.load()
    scorer = CvssScorer()
    expected = {79, 89, 200, 285, 287, 306, 311, 319, 327, 345, 352, 502, 639, 798, 862, 863, 918, 1021}
    assert {int(cwe.removeprefix("CWE-")) for cwe in raw["cwe"]} >= expected
    for cwe, entry in scoring.table.cwe.items():
        assert CWE_SHAPE.fullmatch(cwe)
        if entry.cvss4_vector:
            assert scorer.score(entry.cvss4_vector).version == "4.0"
    for rule_id, entry in scoring.table.rule.items():
        assert rule_id.strip() == rule_id
        if entry.cwe:
            assert CWE_SHAPE.fullmatch(entry.cwe)


@pytest.mark.parametrize(
    "text",
    [
        "this is = not toml [",
        '[generic]\nexploitation = "rumoured"\n',
        "[generic]\nsurprise = 1\n",
        '[cwe."79"]\nautomatable = "yes"\n',
        '[cwe."CWE-79"]\ncvss4_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"\n',
        '[cwe."CWE-79"]\ncvss4_vector = "CVSS:4.0/AV:Q"\n',
        '[rule."X"]\ncwe = "CWE-1 OR 1=1"\n',
    ],
)
def test_bad_defaults_file_is_config_error(tmp_path: Path, text: str) -> None:
    with pytest.raises(ConfigError):
        RuleScoring.load(write(tmp_path, text))


def test_missing_binary_and_oversized_defaults_files(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        RuleScoring.load(tmp_path / "absent.toml")
    binary = tmp_path / "binary.toml"
    binary.write_bytes(b"\xff\xfe\x00junk")
    with pytest.raises(ConfigError):
        RuleScoring.load(binary)
    huge = tmp_path / "huge.toml"
    huge.write_text("# " + "x" * 1_100_000, encoding="utf-8")
    with pytest.raises(ConfigError, match="too large"):
        RuleScoring.load(huge)
