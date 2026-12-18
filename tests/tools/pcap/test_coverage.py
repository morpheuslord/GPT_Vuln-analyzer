"""The pcap report says what was read: packets, bytes, time range, protocols, flows, DNS/HTTP/TLS records."""

from __future__ import annotations

from pathlib import Path

import pytest

from gva.core.run import RunContext
from gva.tools.pcap.aggregates import CaptureAggregates
from gva.tools.pcap.inputs import PcapInput
from gva.tools.pcap.tool import PcapTool

pytest.importorskip("scapy")
from tests.fixtures.pcap.builder import PcapBuilder
from tests.tools.progress_recorder import null_ctx

CTX: RunContext = null_ctx()  # type: ignore[assignment]


def items(report_coverage: object) -> dict[str, str]:
    return {i.label: i.value for i in report_coverage.items}  # type: ignore[attr-defined]


async def test_coverage_counts_what_the_capture_held(tmp_path: Path) -> None:
    b = PcapBuilder()
    b.tcp_session("192.168.1.10", "203.0.113.9", 50000, 21, b"USER bob\r\nPASS hunter2\r\n", b"230 ok\r\n")
    # HTTP on a port the service table does not know: found by its request line.
    b.tcp_session("192.168.1.10", "203.0.113.50", 50001, 8000, b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n")
    b.tcp_session("192.168.1.10", "203.0.113.60", 50002, 9443, b"\x16\x03\x01\x00\x05hello", b"\x16\x03\x03\x00\x02")
    b.dns_query("192.168.1.10", "example.com").dns_query("192.168.1.10", "example.com")
    tool = PcapTool()
    raw = await tool.collect(PcapInput(path=b.write(tmp_path / "cap.pcap")), CTX)
    coverage = tool.analyse(raw).coverage
    found = items(coverage)
    assert found["capture file"].startswith("cap.pcap (")
    assert found["packets"] == str(raw.data["aggregates"]["packets"])
    assert "tcp (" in found["protocols"] and "udp (" in found["protocols"]
    assert found["flows"] == "4"  # three TCP sessions and one DNS flow
    assert found["DNS queries"] == "2 for 1 name"
    assert found["HTTP flows (by port or request line)"] == "1"
    assert found["TLS flows (by port or handshake)"] == "1"
    assert found["time range"] == "2023-11-14 22:13:20 UTC (under a second)"  # the builder's packets 10 ms apart
    assert "Read " in coverage.summary and "2 DNS queries" in coverage.summary
    assert coverage.empty_reason is None
    # Sample lines are flows: endpoints, counts and frames, never payload bytes.
    assert coverage.sample and all(" frame" in line for line in coverage.sample)
    blob = coverage.model_dump_json()
    assert "hunter2" not in blob and "USER bob" not in blob


def test_empty_capture_says_so() -> None:
    coverage = PcapTool.coverage(CaptureAggregates(file_name="empty.pcap"), "empty.pcap")
    assert coverage.empty_reason == "the capture held no packets"
    assert items(coverage)["time range"] == "no packets"


def test_truncated_capture_is_flagged() -> None:
    agg = CaptureAggregates(file_name="big.pcap", packets=10, bytes=1000, first_ts=1.0e9, last_ts=1.0e9 + 5,
                            truncated=True)  # fmt: skip
    assert "read cap" in items(PcapTool.coverage(agg, "big.pcap"))
