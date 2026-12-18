"""Live progress from the config tool: files read, files checked, the Batfish run and its warnings."""

from __future__ import annotations

from pathlib import Path

from gva.tools.config_audit.anomalies import Anomaly
from gva.tools.config_audit.batfish import BatfishAdapter, BatfishResult
from gva.tools.config_audit.tool import ConfigAuditInput, ConfigAuditTool
from tests.tools.progress_recorder import ProgressRecorder, null_ctx

FIXTURES = Path(__file__).parents[2] / "fixtures" / "config"


async def collect(*paths, **kwargs):
    recorder = ProgressRecorder()
    tool = ConfigAuditTool()
    raw = await tool.collect(ConfigAuditInput(paths=list(paths), **kwargs), recorder.ctx())
    return recorder, tool, raw


async def test_files_read_and_checked_with_totals():
    paths = [FIXTURES / "iptables-anomalies.rules", FIXTURES / "sshd_config.weak", FIXTURES / "nftables-basic.nft"]
    recorder, tool, raw = await collect(*paths)
    assert recorder.stages() == ["config: reading 3 files", "config: parsing and checking 3 files"]
    read = recorder.updates("files")
    assert read[0]["current"] == 0 and read[0]["total"] == 3
    assert [u["item"] for u in read if u["item"]] == [p.name for p in paths]
    assert recorder.final("files")["current"] == 3
    checks = recorder.final("checks")
    assert checks["current"] == checks["total"] == 3 and checks["unit"] == "files"
    report = tool.analyse(raw)
    assert recorder.events_message("checks") == f"{len(report.findings)} anomalies and hardening gaps"
    assert recorder.warnings() == []


async def test_checks_run_once_and_match_a_fresh_analysis():
    paths = [FIXTURES / "iptables-anomalies.rules", FIXTURES / "sshd_config.weak"]
    _, tool, raw = await collect(*paths)
    cached = tool.analyse(raw)
    fresh = ConfigAuditTool()
    quiet = await fresh.collect(ConfigAuditInput(paths=paths), null_ctx())
    assert quiet.data == raw.data
    assert fresh.analyse(quiet).model_dump(exclude={"created_at"}) == cached.model_dump(exclude={"created_at"})


async def test_batfish_run_is_staged_and_its_warnings_forwarded(tmp_path, monkeypatch):
    def fake(self, configs):
        anomaly = Anomaly(kind="redundancy", rule_ids=["bf1.0", "bf1.1"], detail="d")
        return BatfishResult(
            anomalies=[anomaly], lines={"bf1.0": "a", "bf1.1": "b"}, warnings=["Batfish row 2 skipped"]
        )

    monkeypatch.setattr(BatfishAdapter, "analyse", fake)
    first, second = tmp_path / "edge.cfg", tmp_path / "core.cfg"
    first.write_text("hostname edge\n")
    second.write_text("hostname core\n")
    recorder, _, _ = await collect(first, second, kind="batfish", batfish_host="bf.internal")
    stages = recorder.stages()
    assert "config: running Batfish on 2 files at bf.internal" in stages
    assert "config: Batfish found 1 anomalies" in stages
    assert recorder.warnings() == ["config: Batfish row 2 skipped"]


async def test_a_parse_failure_is_left_to_analyse(monkeypatch):
    from gva.tools.config_audit.checks import ConfigReportBuilder

    def broken(self, raw, *, progress=None):
        raise RuntimeError("parser bug")

    monkeypatch.setattr(ConfigReportBuilder, "parse", broken)
    recorder, tool, raw = await collect(FIXTURES / "iptables-basic.rules")
    assert recorder.warnings() == ["config: checks could not run during collection (RuntimeError)"]
    assert tool._cache is None and raw.data["files"]
