"""The 17 triage rules as rule files: the same ids, subjects and severities as before the move to the rule engine."""

from __future__ import annotations

from pathlib import Path

import pytest

from gva.errors import ConfigError
from gva.ingest.triage import auth_outcome, check_settings, core_enabled, core_options, parse_rule_option
from tests.rules.compiler_fakes import dns, flow, login, web
from tests.rules.engine_fakes import build, engine_for, log_for, make_store


def hits(tmp_path: Path, records: list, **options: dict) -> dict[str, tuple[str, str]]:  # type: ignore[type-arg]
    """Rule id -> (subject, severity name) for the bundled pack run over ``records``."""
    catalogue = build(tmp_path, overrides=options.get("overrides"))
    with make_store(tmp_path, records) as store:
        found = engine_for(catalogue, log_for(tmp_path)).run(store)
    return {hit.rule_id: (hit.subject, hit.severity.name) for hit in found}


def test_network_rules(tmp_path: Path) -> None:
    scan = [flow(i, i, "203.0.113.9", "10.0.0.5", 1000 + i) for i in range(60)]
    found = hits(tmp_path, scan)
    assert found["GVA-ING-020"] == ("203.0.113.9", "MEDIUM")
    assert found["GVA-ING-021"][1] == "MEDIUM" and found["GVA-ING-021"][0].startswith("203.0.113.9")


def test_network_rules_stay_quiet_on_accepted_traffic(tmp_path: Path) -> None:
    quiet = [flow(i, i, "10.0.0.7", "10.0.0.5", 443, "ACCEPT") for i in range(60)]
    assert not {"GVA-ING-020", "GVA-ING-021"} & set(hits(tmp_path, quiet))


def test_web_rules(tmp_path: Path) -> None:
    rows = [web(i, i, "198.51.100.30", 404, f"/a{i}") for i in range(50)]
    rows += [web(100 + i, i, "198.51.100.31", 401) for i in range(20)]
    found = hits(tmp_path, rows)
    assert found["GVA-ING-030"] == ("198.51.100.30", "MEDIUM")
    assert found["GVA-ING-031"] == ("198.51.100.31", "MEDIUM")


def test_dns_rules(tmp_path: Path) -> None:
    rows = [dns(i, i, f"{'x' * 30}{i:020d}.exfil.example.", "10.0.0.8", "NXDOMAIN") for i in range(100)]
    found = hits(tmp_path, rows)
    assert found["GVA-ING-041"][0] == "10.0.0.8" and found["GVA-ING-041"][1] in {"MEDIUM", "HIGH"}


def test_auth_rules(tmp_path: Path) -> None:
    rows = [login(i, i, False, "192.0.2.50", f"u{i}") for i in range(12)] + [login(20, 30, True, "192.0.2.50", "u3")]
    found = hits(tmp_path, rows)
    assert found["GVA-ING-050"][1] == "MEDIUM" and found["GVA-ING-050"][0] == "192.0.2.50"
    assert found["GVA-ING-052"] == ("192.0.2.50", "HIGH")


def test_a_rule_option_moves_the_bands(tmp_path: Path) -> None:
    scan = [flow(i, i, "203.0.113.9", "10.0.0.5", 1000 + i) for i in range(60)]
    found = hits(tmp_path, scan, overrides={"GVA-ING-020": {"medium": 70}})
    assert "GVA-ING-020" not in found


def test_nothing_in_the_store_means_no_hits(tmp_path: Path) -> None:
    assert hits(tmp_path, []) == {}


def test_auth_outcomes() -> None:
    assert auth_outcome({"class_uid": 3002, "operation": "4625", "principal": "bob"}) == ("fail", "bob", None)
    assert auth_outcome({"message": "user login failed user=alice ip=8.8.8.8"}) == ("fail", "alice", "8.8.8.8")
    assert auth_outcome({"message": "Accepted password for u3 from 192.0.2.50 port 2 ssh2"}) == (
        "success", "u3", "192.0.2.50",
    )  # fmt: skip
    assert auth_outcome({}) is None and auth_outcome({"message": "nothing to see"}) is None


def test_settings_helpers() -> None:
    assert parse_rule_option("GVA-ING-021.medium=30") == ("GVA-ING-021", "medium", 30)
    assert parse_rule_option("GVA-ING-032.extra_patterns={\"a\": \"b\"}")[2] == {"a": "b"}
    for bad in ("nonsense", "=1", "a=1", ".x=1"):
        with pytest.raises(ConfigError):
            parse_rule_option(bad)
    with pytest.raises(ConfigError):
        check_settings(["GVA-ING-999"], {})
    check_settings(["sigma", "sigmahq:*", "attack.t1110", "GVA-ING-001", "GVA-ING-005"], {"GVA-ING-021": {}})
    assert core_enabled("GVA-ING-001", [], {}) and not core_enabled("GVA-ING-001", ["GVA-ING-00*"], {})
    assert not core_enabled("GVA-ING-002", ["gva:GVA-ING-002"], {})
    assert not core_enabled("GVA-ING-003", [], {"GVA-ING-003": {"enabled": False}})
    assert core_options("GVA-ING-001", {"GVA-ING-001": {"medium": 3}})["medium"] == 3
    with pytest.raises(ConfigError):
        core_options("GVA-ING-001", {"GVA-ING-001": {"nope": 1}})
