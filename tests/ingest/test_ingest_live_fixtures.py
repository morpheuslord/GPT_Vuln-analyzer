"""The bundled GVA rule pack on realistic log sets, offline: an attack story, quiet traffic and near misses.

Each set under ``tests/fixtures/ingest/live/`` holds the same four formats (CloudTrail, a web access log,
a Linux auth.log and Windows security events as JSON). The test data dir is empty, so only the pack that
ships with GVA runs, and nothing touches the network.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from test_ingest_tool import collect, make_ctx, observation

from gva.core.evidence import Severity
from gva.ingest.tool import IngestTool
from gva.settings import Settings

LIVE = Path(__file__).resolve().parents[1] / "fixtures" / "ingest" / "live"
CT_ATTACKER = "203.0.113.77"
SSH_ATTACKER = "203.0.113.50"
WEB_ATTACKER = "203.0.113.45"
SCANNER = "198.51.100.200"
FORMATS = {"cloudtrail", "syslog", "web_access", "windows_json"}

# Bundled Sigma-style rules, by the ids they carry in the pack.
SG_OPEN_TO_WORLD = "1c3d8e0f-7b0a-4cd4-9f4a-9d1f3a5b7c09"
TRAIL_TAMPERING = "7d3f9e26-1a4b-4c78-b9ea-3d5f7a9b1c03"
NO_MFA = "3b1f7c52-6a0e-4d4b-9c21-7e5a0f9d8c01"
KEY_FOR_OTHER = "8a0b6c9d-6a9e-4bc3-8e3f-8c0e2f4a6b08"
GUARDDUTY = "9e4a0f38-2b5c-4d89-8afb-4e6a8b0c2d04"


async def triage(settings: Settings, name: str) -> dict[tuple[str, str], Severity]:
    """Run ingest over one fixture set and return {(rule id, subject): severity}."""
    tool = IngestTool()
    raw = await collect(settings, tool, make_ctx(settings), uri=str(LIVE / name))
    assert set(observation(raw).formats) == FORMATS
    assert observation(raw).parse_errors == 0
    return {(finding.rule_id, finding.subject): finding.severity for finding in tool.analyse(raw).findings}


@pytest.fixture
async def attack(settings: Settings) -> dict[tuple[str, str], Severity]:
    return await triage(settings, "attack")


def rules_for(found: dict[tuple[str, str], Severity], rule_id: str) -> dict[str, Severity]:
    return {subject: severity for (rid, subject), severity in found.items() if rid == rule_id}


async def test_attack_story_raises_the_expected_rules(attack: dict[tuple[str, str], Severity]) -> None:
    ids = {rule_id for rule_id, _ in attack}
    expected = {
        "GVA-ING-002",  # CloudTrail stopped
        "GVA-ING-030",  # 80 not-found responses to a scanner
        "GVA-ING-031",  # 401/403 burst
        "GVA-ING-032",  # SQLi, traversal, log4shell, XSS, .env probes
        "GVA-ING-034",  # nikto user agent
        "GVA-ING-050",  # ssh and windows password guessing
        "GVA-ING-051",  # many user names from one address
        "GVA-ING-052",  # a success after the failures
        "GVA-ING-061",  # useradd, cleared event log
        SG_OPEN_TO_WORLD,
        TRAIL_TAMPERING,
        NO_MFA,
        KEY_FOR_OTHER,
        GUARDDUTY,
    }
    assert expected <= ids


async def test_attack_names_the_right_attackers(attack: dict[tuple[str, str], Severity]) -> None:
    assert SSH_ATTACKER in rules_for(attack, "GVA-ING-050")
    assert SSH_ATTACKER in rules_for(attack, "GVA-ING-051")
    # Both the ssh and the CloudTrail sign-in succeeded after five or more failures.
    assert {SSH_ATTACKER, CT_ATTACKER} <= set(rules_for(attack, "GVA-ING-052"))
    assert SCANNER in rules_for(attack, "GVA-ING-030")
    assert SCANNER in rules_for(attack, "GVA-ING-034")
    assert WEB_ATTACKER in rules_for(attack, "GVA-ING-032")


async def test_attack_severities(attack: dict[tuple[str, str], Severity]) -> None:
    # A success after repeated failures, and a probe that was answered with 200, are the serious ones.
    assert all(severity >= Severity.HIGH for severity in rules_for(attack, "GVA-ING-052").values())
    assert rules_for(attack, "GVA-ING-032")[WEB_ATTACKER] >= Severity.HIGH
    assert rules_for(attack, "GVA-ING-050")[SSH_ATTACKER] >= Severity.MEDIUM
    assert rules_for(attack, "GVA-ING-030")[SCANNER] >= Severity.MEDIUM
    assert all(severity >= Severity.HIGH for severity in rules_for(attack, TRAIL_TAMPERING).values())


@pytest.mark.parametrize("name", ["benign", "near"])
async def test_quiet_and_near_threshold_logs_raise_nothing(settings: Settings, name: str) -> None:
    """Normal traffic, and one event under every band (49 not-found, 19 refused, 9 failures, 4 then a success)."""
    assert await triage(settings, name) == {}
