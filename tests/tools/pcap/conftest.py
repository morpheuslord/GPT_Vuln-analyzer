"""Shared helpers: build a capture, read it, and run the checks."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

from gva.core.evidence import DeterministicReport
from gva.tools.pcap.aggregates import CaptureAggregates, PayloadSample
from gva.tools.pcap.capture import CaptureReader
from gva.tools.pcap.checks import PcapChecks
from gva.tools.pcap.credentials import CredentialDetector, CredentialHit
from gva.tools.pcap.inputs import PcapInput

if TYPE_CHECKING:  # the builder needs Scapy; test modules that use it skip when it is missing
    from tests.fixtures.pcap.builder import PcapBuilder


def analyse(
    builder: PcapBuilder, tmp_path: Path
) -> tuple[CaptureAggregates, list[PayloadSample], list[CredentialHit], DeterministicReport]:
    agg, samples = CaptureReader(PcapInput(path=builder.write(tmp_path / "t.pcap"))).read()
    services = {c.conv_id: c.service for c in agg.conversations}
    hits = CredentialDetector().scan(samples, services)
    facts, findings = PcapChecks(agg, hits).run()
    return agg, samples, hits, DeterministicReport(tool="pcap", subject="t.pcap", facts=facts, findings=findings)


class FakeQuarantine:
    """Stands in for the real Quarantine: swaps IPs for placeholders and records what it saw."""

    def __init__(self) -> None:
        self.mapping: dict[str, str] = {}
        self.untrusted_seen: dict[str, str] = {}

    def _swap(self, text: str) -> str:
        import re

        def sub(m: re.Match[str]) -> str:
            return self.mapping.setdefault(m.group(0), f"«ip:{len(self.mapping) + 1}»")

        return re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", sub, text)

    def build(self, report, untrusted, instructions):  # type: ignore[no-untyped-def]
        from gva.core.evidence import EvidencePack, Fact

        self.untrusted_seen.update(untrusted)
        facts = [Fact(**{**f.model_dump(), "value": self._swap(json.dumps(f.value))}) for f in report.facts]
        spans = {k: self._swap(v) for k, v in untrusted.items()}
        pack = EvidencePack(
            tool=report.tool, subject=report.subject, facts=facts, spans=spans,
            pseudonyms={v: k for k, v in self.mapping.items()}, instructions=instructions,
        )  # fmt: skip
        return pack, []
