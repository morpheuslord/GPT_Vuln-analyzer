"""Shared helpers: build a capture, read it, and run the checks."""

from __future__ import annotations

from pathlib import Path

from gva.core.evidence import DeterministicReport
from gva.tools.pcap.aggregates import CaptureAggregates, PayloadSample
from gva.tools.pcap.capture import CaptureReader
from gva.tools.pcap.checks import PcapChecks
from gva.tools.pcap.credentials import CredentialDetector, CredentialHit
from gva.tools.pcap.inputs import PcapInput
from tests.fixtures.pcap.builder import PcapBuilder


def analyse(builder: PcapBuilder, tmp_path: Path) -> tuple[CaptureAggregates, list[PayloadSample], list[CredentialHit], DeterministicReport]:
    agg, samples = CaptureReader(PcapInput(path=builder.write(tmp_path / "t.pcap"))).read()
    services = {c.conv_id: c.service for c in agg.conversations}
    hits = CredentialDetector().scan(samples, services)
    facts, findings = PcapChecks(agg, hits).run()
    return agg, samples, hits, DeterministicReport(tool="pcap", subject="t.pcap", facts=facts, findings=findings)
