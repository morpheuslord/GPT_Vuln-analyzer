"""Builds the compact, quarantined view of a capture that a model may see.

Totals, protocol mix and top talkers always arrive complete as facts. Conversations
become one short line each (with frame indexes), flagged ones first, and the rest sit
behind the ``get_stream`` and ``get_packets`` lookups.
"""

from __future__ import annotations

from typing import Any

from gva.core.evidence import DeterministicReport, DetFinding, EvidencePack, Fact
from gva.llm.quarantine import Quarantine
from gva.tools.pcap.aggregates import Conversation, PayloadSample


class PcapEvidenceBuilder:
    """Shapes a report for the model and renders payload slices as safe text."""

    MAX_CONVERSATION_LINES = 200
    STREAM_PREVIEW_BYTES = 512
    STREAM_LOOKUP_CHARS = 4096
    PACKET_LOOKUP_MAX = 50

    @staticmethod
    def printable(data: bytes, limit: int) -> str:
        """Show bytes as text, escaping everything that is not plain printable ASCII."""
        shown = data[:limit]
        text = "".join(chr(b) if 32 <= b < 127 or b in (10, 13, 9) else f"\\x{b:02x}" for b in shown)
        return text + (f"…[{len(data) - limit} more bytes]" if len(data) > limit else "")

    @staticmethod
    def conversation_line(conv: dict[str, Any] | Conversation) -> str:
        """One compact line per conversation: id, endpoints, counts and frame range."""
        c = conv if isinstance(conv, Conversation) else Conversation.model_validate(conv)
        left = f"{c.src}:{c.sport}" if c.sport is not None else c.src
        right = f"{c.dst}:{c.dport}" if c.dport is not None else c.dst
        return (
            f"{c.conv_id} {c.proto} {left}->{right} pkts={c.packets} bytes={c.bytes} "
            f"frames={c.first_frame}-{c.last_frame} svc={c.service or '-'} flags={''.join(c.flags_seen) or '-'}"
        )

    def stream_preview(self, samples: list[PayloadSample]) -> str:
        """First bytes of each direction, with frame numbers. Samples must already be masked."""
        parts: list[str] = []
        budget = self.STREAM_PREVIEW_BYTES
        for s in samples:
            if budget <= 0:
                break
            chunk = s.data[:budget]
            budget -= len(chunk)
            parts.append(f"[frame {s.frame} {s.direction}] {self.printable(chunk, len(chunk))}")
        return "\n".join(parts)

    def stream_text(self, samples: list[PayloadSample]) -> str:
        """Longer text for the get_stream lookup, capped by characters."""
        text = "\n".join(f"[frame {s.frame} {s.direction}] {self.printable(s.data, len(s.data))}" for s in samples)
        return text[: self.STREAM_LOOKUP_CHARS]

    @staticmethod
    def _bytes_of(fact: Fact) -> int:
        """The byte count a conversation fact holds; 0 if the value is not shaped as expected."""
        count = fact.value.get("bytes") if isinstance(fact.value, dict) else None
        return count if isinstance(count, int) else 0

    def view(self, report: DeterministicReport) -> DeterministicReport:
        """The report as the model sees it: no findings, conversations as compact lines, capped.

        Every fact's subject becomes ``capture``. Subjects hold raw addresses, and quarantine
        pseudonymises fact values and spans but not subjects; each value already names what
        the fact is about.
        """
        convs = [f for f in report.facts if f.kind == "pcap.conversation"]
        flagged = {ref for finding in report.findings for ref in finding.fact_refs}
        convs.sort(key=lambda f: (f.fact_id not in flagged, -self._bytes_of(f)))
        keep = convs[: self.MAX_CONVERSATION_LINES]
        facts = [f for f in report.facts if f.kind != "pcap.conversation"]
        facts += [f.model_copy(update={"value": self.conversation_line(f.value)}) for f in keep]  # type: ignore[arg-type]
        if len(convs) > len(keep):
            facts.append(
                Fact(
                    fact_id="pcap-conv-more",
                    kind="pcap.conversation_overflow",
                    subject="capture",
                    value=(
                        f"{len(convs) - len(keep)} more conversations; "
                        "call get_stream or get_packets with a conversation id"
                    ),
                    source="pcap",
                )
            )
        facts = [fact.model_copy(update={"subject": "capture"}) for fact in facts]
        return DeterministicReport(tool=report.tool, subject=report.subject, facts=facts, findings=[])

    def build(
        self, report: DeterministicReport, untrusted: dict[str, str], quarantine: Quarantine, instructions: str
    ) -> tuple[EvidencePack, list[DetFinding]]:
        """Quarantine the compact view, with only the spans of facts that made it into the view."""
        view = self.view(report)
        shown = {fact.fact_id for fact in view.facts}
        return quarantine.build(view, {k: v for k, v in untrusted.items() if k in shown}, instructions)
