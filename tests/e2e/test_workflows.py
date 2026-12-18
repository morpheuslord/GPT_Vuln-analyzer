"""Every bundled workflow in integrations/workflows through ``gva run``, models off, loopback only."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from tests.e2e import datagen
from tests.e2e.conftest import WORKFLOWS, Gva, Result, check_json_report, require_module
from tests.e2e.targets import OPENAPI, WebTarget

RUN = ("--llm-mode", "off", "--progress", "plain", "--no-color")
BUNDLED = sorted(p.name for p in WORKFLOWS.glob("*.yaml") if p.name != "scope.example.yaml")


def run(gva: Gva, workflow: Path, *args: str, codes: tuple[int, ...] = (0, 1)) -> tuple[Result, Path]:
    out = gva.root / f"out-{workflow.stem}"
    state = gva.root / f"{workflow.stem}.db"
    result = gva("run", str(workflow), *args, *RUN, "--out-dir", str(out), "--state", str(state), "-o", "json")
    result.assert_clean(*codes)
    assert f"finished {yaml.safe_load(workflow.read_text())['name']}" in result.stderr
    return result, out


def test_every_bundled_workflow_is_listed() -> None:
    assert BUNDLED == [
        "api-triage-openapi.yaml",
        "cloudtrail-daily-triage.yaml",
        "external-attack-surface.yaml",
        "pcap-batch.yaml",
    ]


@pytest.mark.parametrize("name", BUNDLED)
def test_bundled_workflow_dry_run_plans_every_step(gva: Gva, name: str) -> None:
    """As shipped: the workflow's own inputs and its relative scope file, run from another folder."""
    result = gva("run", str(WORKFLOWS / name), "--dry-run").assert_clean()
    steps = [step["id"] for step in yaml.safe_load((WORKFLOWS / name).read_text())["steps"]]
    planned = " ".join(line for line in result.stdout.splitlines() if line.startswith("layer "))
    for step in steps:
        assert step in planned


def test_api_triage_openapi(gva: Gva, web: WebTarget, loopback_scope: Path, tmp_path: Path) -> None:
    spec = datagen.openapi_file(tmp_path / "openapi.json", OPENAPI)
    args = ("-i", f"base_url={web.url}", "-i", f"spec_path={spec}", "--scope", str(loopback_scope))
    result, out = run(gva, WORKFLOWS / "api-triage-openapi.yaml", *args)
    report = check_json_report(result.report(out, ".json"))
    assert report["findings"] and report["errors"] == {}


def test_cloudtrail_daily_triage_on_a_local_folder(gva: Gva, tmp_path: Path) -> None:
    logs = datagen.cloud_logs(tmp_path / "cloud")
    result, out = run(gva, WORKFLOWS / "cloudtrail-daily-triage.yaml", "-i", f"uri={logs / 'aws'}")
    report = check_json_report(result.report(out, ".json"))
    assert any("CloudTrail" in f["title"] for f in report["findings"])


def test_pcap_batch_takes_a_list_of_captures(gva: Gva, tmp_path: Path) -> None:
    require_module("scapy")
    one = datagen.pcap_with_cleartext(tmp_path / "one.pcap")
    two = datagen.pcap_with_cleartext(tmp_path / "two.pcap")
    result, out = run(gva, WORKFLOWS / "pcap-batch.yaml", "-i", f"captures={one},{two}")
    assert "for_each must give a list" not in result.stdout + result.stderr
    report = check_json_report(result.report(out, ".json"))
    assert report["errors"] == {}
    assert any("Cleartext credentials" in f["title"] for f in report["findings"])


def test_external_attack_surface_offline(gva: Gva, tmp_path: Path) -> None:
    """The bundled workflow with certificate-transparency lookups off and a name that never resolves."""
    workflow = yaml.safe_load((WORKFLOWS / "external-attack-surface.yaml").read_text())
    words = tmp_path / "words.txt"
    words.write_text("www\napi\nmail\n", encoding="utf-8")
    workflow["steps"][0]["with"].update(use_ct=False, probe_takeover=False, wordlist=str(words))
    workflow.pop("scope", None)
    copy = tmp_path / "external-attack-surface.yaml"
    copy.write_text(yaml.safe_dump(workflow), encoding="utf-8")
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        'allow:\n  domains: ["gva-e2e.invalid", "*.gva-e2e.invalid"]\nlimits:\n  requests_per_second: 50\n',
        encoding="utf-8",
    )
    result, out = run(gva, copy, "-i", "domain=gva-e2e.invalid", "--scope", str(scope))
    check_json_report(result.report(out, ".json"))
