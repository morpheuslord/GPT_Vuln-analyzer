import os
import stat
from pathlib import Path

import pytest

from gva.errors import ConfigError, GVAError, ToolUnavailable
from gva.tools.nmap.models import NmapInputs
from gva.tools.nmap.profiles import PROFILES
from gva.tools.nmap.runner import MAX_OUTPUT, NmapRunner


def fake_nmap(tmp_path: Path, body: str) -> str:
    script = tmp_path / "nmap"
    script.write_text("#!/bin/sh\n" + body)
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return str(script)


def test_args_are_list_with_double_dash():
    args = NmapRunner().build_args(NmapInputs(target="10.0.0.1"), ["10.0.0.1"])
    assert args[-2:] == ["--", "10.0.0.1"] and "-oX" in args and args[args.index("-oX") + 1] == "-"


def test_ports_override_replaces_profile_ports():
    args = NmapRunner().build_args(NmapInputs(target="a.com", ports="22,80"), ["1.1.1.1"])
    assert "--top-ports" not in args and args[args.index("-p") + 1] == "22,80"
    full = NmapRunner().build_args(NmapInputs(target="a.com", profile=3, ports="22"), ["1.1.1.1"])
    assert "-p-" not in full and "-p" in full


def test_sudo_prefixed_only_when_requested():
    runner = NmapRunner()
    assert runner.build_args(NmapInputs(target="a.com", profile=6), ["1.1.1.1"], use_sudo=True)[:2] == ["sudo", "-n"]
    assert runner.build_args(NmapInputs(target="a.com"), ["1.1.1.1"])[0] == "nmap"


def test_needs_sudo_follows_profile(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert NmapRunner.needs_sudo(PROFILES[6]) and not NmapRunner.needs_sudo(PROFILES[1])
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert not NmapRunner.needs_sudo(PROFILES[6])


async def test_missing_binary_unavailable():
    with pytest.raises(ToolUnavailable):
        await NmapRunner("definitely-not-nmap").run(NmapInputs(target="a.com"), ["1.1.1.1"])


async def test_no_targets_rejected():
    with pytest.raises(GVAError):
        await NmapRunner().run(NmapInputs(target="a.com"), [])


async def test_returns_xml(tmp_path):
    binary = fake_nmap(tmp_path, "echo '<nmaprun/>'\n")
    assert "<nmaprun" in await NmapRunner(binary).run(NmapInputs(target="a.com"), ["1.1.1.1"])


async def test_timeout_kills_process(tmp_path):
    binary = fake_nmap(tmp_path, "sleep 30\n")
    with pytest.raises(GVAError, match="timed out"):
        await NmapRunner(binary).run(NmapInputs(target="a.com", timeout_s=1), ["1.1.1.1"])


async def test_nonzero_exit_with_stderr(tmp_path):
    binary = fake_nmap(tmp_path, "echo 'boom' >&2\nexit 3\n")
    with pytest.raises(GVAError, match="boom"):
        await NmapRunner(binary).run(NmapInputs(target="a.com"), ["1.1.1.1"])


async def test_nonzero_exit_but_valid_xml_returned(tmp_path):
    binary = fake_nmap(tmp_path, "echo '<nmaprun/>'\nexit 1\n")
    assert "<nmaprun" in await NmapRunner(binary).run(NmapInputs(target="a.com"), ["1.1.1.1"])


async def test_huge_stdout_capped(tmp_path):
    binary = fake_nmap(tmp_path, "head -c 40000000 /dev/zero | tr '\\0' 'a'\n")
    out = await NmapRunner(binary).run(NmapInputs(target="a.com"), ["1.1.1.1"])
    assert len(out) <= MAX_OUTPUT


def test_ipv6_targets_get_dash_6_before_targets():
    args = NmapRunner().build_args(NmapInputs(target="2001:db8::1"), ["2001:db8::1"])
    assert "-6" in args and args.index("-6") < args.index("--") and args[-1] == "2001:db8::1"
    assert "-6" not in NmapRunner().build_args(NmapInputs(target="10.0.0.1"), ["10.0.0.0/30"])
    assert "-6" in NmapRunner().build_args(NmapInputs(target="2001:db8::/120"), ["2001:db8::/120"])


@pytest.mark.parametrize("targets", [["10.0.0.1", "2001:db8::1"], ["web.example.com"], ["-oN"]])
def test_mixed_families_or_non_addresses_refused(targets):
    with pytest.raises(GVAError):
        NmapRunner().build_args(NmapInputs(target="10.0.0.1"), targets)


def test_scan_args_from_port_plan_used_as_given():
    scan_args = ["-Pn", "-sT", "--top-ports", "100", "--exclude-ports", "23"]
    args = NmapRunner().build_args(NmapInputs(target="10.0.0.1"), ["10.0.0.1"], scan_args=scan_args)
    assert args[1:7] == scan_args


async def test_sudo_missing_is_config_error(tmp_path, monkeypatch):
    binary = fake_nmap(tmp_path, "echo '<nmaprun/>'\n")
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    with pytest.raises(ConfigError, match="sudo"):
        await NmapRunner(binary).run(NmapInputs(target="a.com", profile=6), ["10.0.0.1"], use_sudo=True)
