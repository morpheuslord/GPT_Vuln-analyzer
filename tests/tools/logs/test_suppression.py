from datetime import date
from pathlib import Path

import pytest

from gva.errors import ConfigError
from gva.tools.logs.grouping import ActionGroup
from gva.tools.logs.suppression import FalsePositiveList

TODAY = date(2026, 12, 16)


def group(**kw: object) -> ActionGroup:
    return ActionGroup(key_kind="signature", key="k", **kw)  # type: ignore[arg-type]


def write(tmp_path: Path, body: str) -> Path:
    p = tmp_path / "fp.toml"
    p.write_text(body)
    return p


def test_bundled_rule_matches_cron_only() -> None:
    fp = FalsePositiveList()
    assert fp.matches(group(programs=["cron"]), TODAY).rule_id == "fp-cron-hourly"  # type: ignore[union-attr]
    assert fp.matches(group(programs=["cron", "sshd"]), TODAY) is None


def test_user_rule_by_signature_id_and_cidr(fx: Path) -> None:
    fp = FalsePositiveList(fx / "known_fp.toml")
    hit = fp.matches(group(signature_ids=[2009358], src_ips=["192.0.2.10"]), TODAY)
    assert hit is not None and hit.rule_id == "fp-nmap-internal-scanner" and not hit.overridden
    assert fp.matches(group(signature_ids=[2009358], src_ips=["203.0.113.5"]), TODAY) is None
    assert fp.matches(group(signature_ids=[2009358, 1], src_ips=["192.0.2.10"]), TODAY) is None


def test_expired_rule_ignored(tmp_path: Path) -> None:
    fp = FalsePositiveList(write(tmp_path, '[[rule]]\nid="r"\nexpires = 2020-01-01\n[rule.match]\nsignature_id = 5\n'))
    assert fp.matches(group(signature_ids=[5]), TODAY) is None


def test_suppression_cannot_hide_critical_signal(fx: Path) -> None:
    fp = FalsePositiveList(fx / "known_fp.toml")
    d = fp.matches(group(signature_ids=[2009358], src_ips=["192.0.2.10"], top_sev_hint=1), TODAY)
    assert d is not None and d.overridden


@pytest.mark.parametrize(
    "body",
    [
        "not toml at all [",
        '[[rule]]\nid="r"\n[rule.match]\n',
        '[[rule]]\nid="r"\n[rule.match]\nsignature_regex = ".*"\n',
        '[[rule]]\nid="r"\n[rule.match]\nsignature_regex = "(a+)+$"\n',
        '[[rule]]\nid="r"\n[rule.match]\nsignature_regex = "("\n',
        '[[rule]]\nid="r"\n[rule.match]\nsrc_cidr = "0.0.0.0/0"\n',
        '[[rule]]\nid="r"\n[rule.match]\nsrc_cidr = "banana"\n',
        '[[rule]]\n[rule.match]\nprogram = "x"\n',
    ],
)
def test_bad_rule_files_raise_config_error(tmp_path: Path, body: str) -> None:
    with pytest.raises(ConfigError):
        FalsePositiveList(write(tmp_path, body))


def test_missing_user_file_raises_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        FalsePositiveList(tmp_path / "nope.toml")


def test_regex_rule_matches_all_signatures(tmp_path: Path) -> None:
    fp = FalsePositiveList(write(tmp_path, '[[rule]]\nid="r"\n[rule.match]\nsignature_regex = "^ET POLICY"\n'))
    assert fp.matches(group(signatures=["ET POLICY a", "ET POLICY b"]), TODAY)
    assert fp.matches(group(signatures=["ET POLICY a", "ET EXPLOIT b"]), TODAY) is None
    assert fp.matches(group(signatures=[]), TODAY) is None
