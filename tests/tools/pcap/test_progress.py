"""Live progress from the pcap tool: packets read, flows seen, problems warned, nothing from a payload."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from gva.tools.pcap.capture import CaptureReader
from gva.tools.pcap.inputs import PcapInput
from gva.tools.pcap.tool import PcapTool
from tests.tools.progress_recorder import ProgressRecorder, null_ctx

pytest.importorskip("scapy")  # the capture builder needs the optional pcap extra
from tests.fixtures.pcap.builder import PcapBuilder


def capture() -> PcapBuilder:
    b = PcapBuilder()
    b.tcp_session("192.168.1.10", "203.0.113.9", 50000, 21, b"USER bob\r\nPASS hunter2\r\n", b"230 ok\r\n")
    b.tcp_session("192.168.1.10", "203.0.113.50", 50001, 80, b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\nhi")
    return b


async def collect(path: Path, **kw: Any) -> tuple[ProgressRecorder, dict[str, Any]]:
    recorder = ProgressRecorder()
    raw = await PcapTool().collect(PcapInput(path=path, **kw), recorder.ctx())  # type: ignore[arg-type]
    return recorder, raw.data


async def test_packets_and_flows_are_counted(tmp_path: Path) -> None:
    recorder, data = await collect(capture().write(tmp_path / "c.pcap"))
    agg = data["aggregates"]
    flows = len(agg["conversations"])
    stages = recorder.stages()
    assert stages[0] == "pcap: reading c.pcap"
    assert stages[-1] == (
        f"pcap: read {agg['packets']} packets in {flows} flows; "
        f"checking {len(data['samples'])} payload samples for cleartext credentials"
    )
    packets = recorder.final("packets")
    assert packets["current"] == agg["packets"] > 0 and packets["total"] is None and packets["unit"] == "packets"
    assert recorder.final("flows")["current"] == flows == 2
    assert recorder.warnings() == []
    shown = recorder.text()
    assert "hunter2" not in shown and "192.168.1.10" not in shown


async def test_undecodable_packets_and_caps_become_warnings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fold = CaptureReader._fold

    def flaky(self: CaptureReader, pkt: Any, frame: int) -> None:
        if frame % 2:
            raise ValueError("odd packet")
        fold(self, pkt, frame)

    monkeypatch.setattr(CaptureReader, "_fold", flaky)
    monkeypatch.setattr(CaptureReader, "MAX_PACKET_WARNINGS", 2)
    recorder, data = await collect(capture().write(tmp_path / "c.pcap"), max_packets=9)
    warnings = recorder.warnings()
    assert warnings[:2] == [
        "pcap: packet 1 could not be decoded (ValueError)",
        "pcap: packet 3 could not be decoded (ValueError)",
    ]
    assert "pcap: max_packets (9) reached; later packets are not counted" in warnings
    assert "pcap: 5 packets could not be decoded and are counted as unparsed" in warnings
    assert recorder.final("packets")["current"] == data["aggregates"]["packets"] == 9
    assert recorder.events_message("packets") == "5 undecodable"


async def test_progress_does_not_change_the_observation(tmp_path: Path) -> None:
    path = capture().write(tmp_path / "c.pcap")
    _, loud = await collect(path)
    quiet = (await PcapTool().collect(PcapInput(path=path), null_ctx())).data  # type: ignore[arg-type]
    assert loud == quiet
