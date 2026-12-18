"""Live progress from the nmap tool: stages, finished hosts counted from the XML, elapsed heartbeats."""

import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from gva.errors import GVAError
from gva.scope import Limits
from gva.tools.nmap.models import NmapInputs
from gva.tools.nmap.runner import NmapRunner
from gva.tools.nmap.tool import NmapTool
from tests.tools.progress_recorder import ProgressRecorder

FIX = Path(__file__).parent.parent.parent / "fixtures" / "nmap"
NO_INTEL = FIX / "no-intel-here.db"


class Guard:
    limits = Limits(max_hosts=256)

    def check_target(self, target):
        kind = "cidr" if "/" in target else ("ip" if target[0].isdigit() else "domain")
        return SimpleNamespace(kind=kind, value=target, host=target, port=None)

    def check_tier(self, tier):
        return None

    def check_port(self, port):
        return None


def make_ctx(recorder, resolved=("10.0.0.10", "10.0.0.11")):
    async def resolve(host):
        return list(resolved)

    return SimpleNamespace(
        guard=Guard(), resolve=resolve, settings=SimpleNamespace(intel_db=NO_INTEL), progress=recorder.reporter
    )


class HostReportingRunner:
    """Takes ``hosts`` like the real runner and advances it once per host in the XML."""

    def __init__(self, xml):
        self.xml = xml

    @staticmethod
    def needs_sudo(profile):
        return False

    async def run(self, inputs, targets, *, use_sudo=False, scan_args=None, hosts=None):
        for target in targets:
            await hosts.advance(item=target)
        return self.xml


class OldRunner:
    """A stand-in runner whose ``run`` predates ``hosts``; it must still be called the old way."""

    def __init__(self, xml):
        self.xml = xml

    @staticmethod
    def needs_sudo(profile):
        return False

    async def run(self, inputs, targets, *, use_sudo=False, scan_args=None):
        return self.xml


async def test_stages_and_host_counts_for_a_resolved_name():
    recorder = ProgressRecorder()
    xml = (FIX / "multi_host.xml").read_text()
    await NmapTool(runner=HostReportingRunner(xml)).collect(NmapInputs(target="web.example.com"), make_ctx(recorder))
    stages = recorder.stages()
    assert stages[0] == "nmap: resolving web.example.com"
    assert "nmap: web.example.com resolved to 2 address(es)" in stages
    assert any(s.startswith("nmap: running profile 1 (Quick) on 2 IPv4 address(es)") for s in stages)
    run_stage = next(e for e in recorder.events if e.kind == "stage" and "running profile" in e.message)
    assert (
        run_stage.data["profile"] == 1 and run_stage.data["addresses"] == 2 and "--top-ports" in run_stage.data["args"]
    )
    final = recorder.final("nmap hosts (IPv4)")
    assert final["total"] == 2 and final["current"] == 2 and final["unit"] == "hosts"
    assert recorder.items("nmap hosts (IPv4)") == ["10.0.0.10", "10.0.0.11"]
    assert stages[-1].startswith("nmap: 2 host(s) up, ")


async def test_a_runner_without_hosts_still_works_and_the_task_finishes():
    recorder = ProgressRecorder()
    xml = (FIX / "quick_open.xml").read_text()
    raw = await NmapTool(runner=OldRunner(xml)).collect(NmapInputs(target="10.0.0.5"), make_ctx(recorder))
    assert raw.data["xml"] == [xml]
    final = recorder.final("nmap hosts (IPv4)")
    assert final["total"] == 1 and final["current"] == 0
    assert not any("resolving" in s for s in recorder.stages())  # an address is never resolved


async def test_cidr_total_counts_every_address():
    recorder = ProgressRecorder()
    xml = (FIX / "quick_open.xml").read_text()
    await NmapTool(runner=OldRunner(xml)).collect(NmapInputs(target="10.0.0.0/30"), make_ctx(recorder))
    assert recorder.final("nmap hosts (IPv4)")["total"] == 4


async def test_recorded_xml_announces_the_file():
    recorder = ProgressRecorder()
    await NmapTool(runner=OldRunner("")).collect(
        NmapInputs(target="10.0.0.5", xml_file=FIX / "quick_open.xml"), make_ctx(recorder)
    )
    assert "nmap: reading recorded XML quick_open.xml" in recorder.stages()
    assert "nmap hosts (IPv4)" not in recorder.tasks()


def fake_nmap(tmp_path: Path, body: str) -> str:
    script = tmp_path / "nmap"
    script.write_text("#!/bin/sh\n" + body)
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return str(script)


async def test_real_runner_counts_hosts_as_the_xml_arrives(tmp_path):
    xml = FIX / "multi_host.xml"
    binary = fake_nmap(tmp_path, f"cat '{xml}'\necho 'noise' >&2\n")
    recorder = ProgressRecorder()
    task = recorder.reporter.task("hosts", total=2, unit="hosts")
    out = await NmapRunner(binary).run(NmapInputs(target="a.com"), ["10.0.0.10"], hosts=task)
    assert out == xml.read_text()
    assert recorder.items("hosts") == ["10.0.0.10", "10.0.0.11"]
    assert recorder.updates("hosts")[-1]["current"] == 2


async def test_real_runner_output_is_the_same_with_and_without_progress(tmp_path):
    binary = fake_nmap(tmp_path, f"cat '{FIX / 'quick_open.xml'}'\nexit 1\n")
    plain = await NmapRunner(binary).run(NmapInputs(target="a.com"), ["10.0.0.5"])
    task = ProgressRecorder().reporter.task("hosts", total=1, unit="hosts")
    live = await NmapRunner(binary).run(NmapInputs(target="a.com"), ["10.0.0.5"], hosts=task)
    assert plain == live and task.current == 1


async def test_real_runner_with_progress_still_times_out(tmp_path):
    binary = fake_nmap(tmp_path, "sleep 30\n")
    task = ProgressRecorder().reporter.task("hosts", total=1, unit="hosts")
    with pytest.raises(GVAError, match="timed out"):
        await NmapRunner(binary).run(NmapInputs(target="a.com", timeout_s=1), ["10.0.0.5"], hosts=task)
