"""The config report lists each file with its detected type and what was evaluated in it."""

from __future__ import annotations

from pathlib import Path

from gva.tools.config_audit.tool import ConfigAuditInput, ConfigAuditTool
from tests.tools.progress_recorder import null_ctx

SSHD = "PermitRootLogin yes\nPasswordAuthentication yes\nCiphers aes128-cbc\nInclude /etc/ssh/x.conf\nMatch User b\n"
IPTABLES = """*filter
:INPUT DROP [0:0]
-A INPUT -m comment --comment "password=hunter2" -p udp -j ACCEPT
-A INPUT -p tcp --dport 22 -j ACCEPT
-A INPUT -p tcp --dport 22 -s 10.0.0.0/8 -j DROP
COMMIT
"""


async def coverage(*paths: Path):  # type: ignore[no-untyped-def]
    tool = ConfigAuditTool()
    raw = await tool.collect(ConfigAuditInput(paths=list(paths)), null_ctx())  # type: ignore[arg-type]
    return tool.analyse(raw).coverage


def items(cov) -> dict[str, str]:  # type: ignore[no-untyped-def]
    return {i.label: i.value for i in cov.items}


async def test_sshd_and_iptables_files(tmp_path: Path) -> None:
    sshd = tmp_path / "sshd_config"
    sshd.write_text(SSHD, encoding="utf-8")
    rules = tmp_path / "fw.rules"
    rules.write_text(IPTABLES, encoding="utf-8")
    cov = await coverage(sshd, rules)
    found = items(cov)
    assert found["files read"] == f"sshd_config (sshd, {len(SSHD)} B), fw.rules (iptables, {len(IPTABLES)} B)"
    assert found["config types"] == "iptables (1), sshd (1)"
    assert found["firewall rules evaluated"].startswith("3 in 1 chain")
    assert found["sshd settings read"] == "3 global, 1 Match block"
    assert found["sshd checks run"].startswith("22 per file")
    assert found["checks skipped"].startswith("2 ")  # the Include line, and irrelevance analysis
    assert cov.summary.startswith("Read 2 config files (iptables (1), sshd (1)) and found ")
    assert "sshd_config:1 permitrootlogin yes" in cov.sample
    assert "fw.rules:4 -A INPUT -p tcp --dport 22 -j ACCEPT" in cov.sample
    assert any(line.startswith("fw.rules:3 -A INPUT -m comment") for line in cov.sample)  # sampled, redacted
    assert "hunter2" not in cov.model_dump_json()
