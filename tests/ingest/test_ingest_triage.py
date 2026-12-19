"""Log triage rules: one quick run each on generated rows, plus settings checks."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from gva.errors import ConfigError
from gva.ingest import triage
from gva.ingest.triage import auth_outcome, build_rules, parse_rule_option

T0 = datetime(2026, 12, 18, 10, 0, tzinfo=UTC)


def rule(rule_id: str, **options: Any) -> triage.TriageRule:
    return next(r for r in build_rules(overrides={rule_id: options}) if r.rule_id == rule_id)


def flow(i: int, src: str, dst: str, port: int, action: str = "REJECT", size: int = 60) -> dict[str, Any]:
    return {"record_id": f"R{i}", "time": T0 + timedelta(seconds=i), "format": "vpc_flow", "src": src,
            "dst": dst, "dport": port, "action": action, "state": None, "bytes": size}  # fmt: skip


def web(i: int, src: str, code: int, target: str = "/", ua: str = "Mozilla/5.0") -> dict[str, Any]:
    return {"record_id": f"W{i}", "time": T0 + timedelta(seconds=i), "format": "web_access", "src": src,
            "code": code, "path": target, "target": target, "ua": ua, "host": None}  # fmt: skip


def test_network_rules() -> None:
    scan = [flow(i, "203.0.113.9", "10.0.0.5", 1000 + i) for i in range(60)]
    assert rule("GVA-ING-020", medium=50).detect(scan)[0].total_records == 60
    assert "probed 60 ports" in rule("GVA-ING-021").detect(scan)[0].title
    sweep = [flow(i, "203.0.113.9", f"10.0.1.{i}", 445) for i in range(25)]
    assert rule("GVA-ING-022").detect(sweep)[0].subject == "203.0.113.9"
    exposed = [flow(1, "8.8.8.8", "10.0.0.5", 22, "ACCEPT"), flow(2, "8.8.8.8", "10.0.0.5", 22, "REJECT")]
    hits = rule("GVA-ING-023").detect(exposed)
    assert [h.subject for h in hits] == ["10.0.0.5:22"] and hits[0].total_records == 1
    big = [flow(1, "10.0.0.7", "8.8.4.4", 443, "ACCEPT", 3_000_000_000)]
    assert rule("GVA-ING-024").detect(big)[0].severity.name == "MEDIUM"


def test_web_rules() -> None:
    rows = [web(i, "198.51.100.30", 404, f"/a{i}") for i in range(50)]
    rows += [web(100 + i, "198.51.100.31", 401) for i in range(20)]
    rows += [web(200, "198.51.100.32", 200, "/x?id=1%20UNION%20SELECT%20a"), web(201, "1.1.1.1", 200, ua="Nikto/2")]
    rows += [web(300 + i, "1.2.3.4", 503) for i in range(50)]
    found = {hit.rule_id for r in build_rules() if r.family == "web" for hit in r.detect(rows)}
    assert found == {"GVA-ING-030", "GVA-ING-031", "GVA-ING-032", "GVA-ING-033", "GVA-ING-034"}


def test_dns_rules() -> None:
    rows = [{"record_id": f"D{i}", "time": T0 + timedelta(seconds=i), "format": "route53_resolver",
             "src": "10.0.0.8", "query": f"{'x' * 30}{i:020d}.exfil.example.", "rcode": "NXDOMAIN"}
            for i in range(100)]  # fmt: skip
    assert rule("GVA-ING-040").detect(rows)[0].subject == "10.0.0.8"
    assert rule("GVA-ING-041").detect(rows)[0].total_records == 100


def test_auth_rules_and_outcomes() -> None:
    lines = [f"Failed password for invalid user u{i} from 192.0.2.50 port 1 ssh2" for i in range(12)]
    lines.append("Accepted password for u3 from 192.0.2.50 port 2 ssh2")
    rows = []
    for i, text in enumerate(lines):
        outcome = auth_outcome({"message": text, "class_uid": 0})
        assert outcome is not None
        rows.append({"record_id": f"A{i}", "time": T0 + timedelta(seconds=i), "outcome": outcome[0],
                     "user": outcome[1], "ip": outcome[2]})  # fmt: skip
    found = {hit.rule_id for r in build_rules() if r.family == "auth" for hit in r.detect(rows)}
    assert found == {"GVA-ING-050", "GVA-ING-051", "GVA-ING-052"}
    assert auth_outcome({"class_uid": 3002, "operation": "4625", "principal": "bob"}) == ("fail", "bob", None)
    assert auth_outcome({"message": "user login failed user=alice ip=8.8.8.8"}) == ("fail", "alice", "8.8.8.8")


def test_app_rules() -> None:
    rows = [{"record_id": f"P{i}", "time": T0 + timedelta(seconds=i), "source": "app.log", "is_error": True,
             "message": "ERROR db timeout" if i else "SQLSTATE[42000]: syntax error"} for i in range(50)]  # fmt: skip
    found = {hit.rule_id for r in build_rules() if r.family == "app" for hit in r.detect(rows)}
    assert found == {"GVA-ING-060", "GVA-ING-061"}


def test_settings_are_checked() -> None:
    assert all(r.rule_id != "GVA-ING-024" for r in build_rules(disabled=["GVA-ING-024"]))
    assert all(r.rule_id != "GVA-ING-034" for r in build_rules(overrides={"GVA-ING-034": {"enabled": False}}))
    with pytest.raises(ConfigError):
        build_rules(disabled=["GVA-ING-999"])
    with pytest.raises(ConfigError):
        build_rules(overrides={"GVA-ING-021": {"nope": 1}})
    with pytest.raises(ConfigError):
        build_rules(overrides={"GVA-ING-032": {"extra_patterns": {"bad": "("}}})
    assert parse_rule_option("GVA-ING-021.medium=30") == ("GVA-ING-021", "medium", 30)
    assert rule("GVA-ING-021", medium=3, high=5).options.medium == 3  # type: ignore[attr-defined]
