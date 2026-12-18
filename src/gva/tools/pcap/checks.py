"""Turns capture aggregates and credential hits into facts and deterministic findings."""

from __future__ import annotations

import math
from collections import Counter

from gva.core.evidence import DetFinding, Fact, Severity
from gva.tools.pcap.aggregates import CaptureAggregates, Conversation
from gva.tools.pcap.credentials import CredentialHit


class PcapChecks:
    """All pcap rules in one place. Thresholds are class attributes so tests can pin them."""

    RULE_SOURCE = "gva.pcap"
    RULE_VERSION = "1"
    SCAN_FAN_OUT = 100
    GRATUITOUS_ARP_FLOOD = 50
    DNS_LONG_LABEL = 52
    DNS_MANY_SUBDOMAINS = 20
    DNS_ENTROPY = 3.2
    MAX_CONVERSATION_FACTS = 2000
    TOP_DNS_NAMES = 10

    def __init__(self, aggregates: CaptureAggregates, hits: list[CredentialHit]) -> None:
        self.agg = aggregates
        self.hits = hits
        self.facts: list[Fact] = []
        self.findings: list[DetFinding] = []
        self._conv_by_id = {c.conv_id: c for c in aggregates.conversations}

    def run(self) -> tuple[list[Fact], list[DetFinding]]:
        """Run every rule and return the facts and findings, in a stable order."""
        self._totals()
        self._arp()
        self._credentials()
        self._scans()
        self._dns()
        self._conversations()
        return self.facts, self.findings

    def _fact(self, fact_id: str, kind: str, subject: str, value: object, source: str = "pcap") -> str:
        self.facts.append(Fact(fact_id=fact_id, kind=kind, subject=subject, value=value, source=source))  # type: ignore[arg-type]
        return fact_id

    def _finding(
        self,
        rule_id: str,
        title: str,
        severity: Severity,
        subject: str,
        refs: list[str],
        confidence: float,
        description: str = "",
    ) -> None:
        self.findings.append(
            DetFinding(
                rule_id=rule_id,
                rule_source=self.RULE_SOURCE,
                rule_version=self.RULE_VERSION,
                title=title,
                description=description,
                severity=severity,
                subject=subject,
                fact_refs=refs,
                rule_confidence=confidence,
            )
        )

    def _describe(self, conv: Conversation) -> str:
        return f"{conv.src}->{conv.dst}:{conv.dport}" if conv.dport is not None else f"{conv.src}->{conv.dst}"

    def _totals(self) -> None:
        agg = self.agg
        self._fact(
            "pcap-totals", "pcap.totals", "capture",
            {
                "packets": agg.packets, "bytes": agg.bytes, "duration_seconds": round(agg.duration, 3),
                "first_ts": agg.first_ts, "last_ts": agg.last_ts, "conversations": len(agg.conversations),
                "unique_ips": agg.unique_ips, "unparsed_packets": agg.unparsed_packets,
                "complete": not agg.truncated,
            },
        )  # fmt: skip
        self._fact("pcap-mix", "pcap.proto_mix", "capture", dict(agg.proto_counts))
        self._fact("pcap-talkers", "pcap.top_talkers", "capture", [[ip, n] for ip, n in agg.top_talkers])
        top_ports = sorted(agg.port_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
        self._fact("pcap-ports", "pcap.top_ports", "capture", [[p, n] for p, n in top_ports])
        if agg.eapol_packets:
            ref = self._fact("pcap-eapol", "pcap.eapol", "capture", {"packets": agg.eapol_packets})
            self._finding(
                "PCAP-EAPOL-001", "EAPOL (802.1X/WPA handshake) frames present", Severity.INFO, "capture", [ref], 0.9
            )

    def _arp(self) -> None:
        # Fact ids are numbered, never built from addresses: ids reach the model unpseudonymised.
        clashes = [(ip, macs) for ip, macs in sorted(self.agg.arp_bindings.items()) if len(macs) >= 2]
        for n, (ip, macs) in enumerate(clashes, 1):
            ref = self._fact(f"pcap-arp-{n}", "pcap.arp_binding", ip, {"ip": ip, "macs": macs})
            self._finding(
                "PCAP-ARP-001", "IP address claimed by more than one MAC address", Severity.HIGH, ip, [ref], 0.8,
                "Possible ARP spoofing or MAC cloning; a failover pair can also look like this.",
            )  # fmt: skip
        if self.agg.arp_gratuitous >= self.GRATUITOUS_ARP_FLOOD:
            ref = self._fact(
                "pcap-arp-gratuitous", "pcap.arp_gratuitous", "capture", {"count": self.agg.arp_gratuitous}
            )
            self._finding("PCAP-ARP-002", "Burst of gratuitous ARP", Severity.MEDIUM, "capture", [ref], 0.6)

    def _credentials(self) -> None:
        by_conv: dict[str, list[CredentialHit]] = {}
        for hit in (h for h in self.hits if h.reportable):
            by_conv.setdefault(hit.conv_id, []).append(hit)
        for n, (conv_id, hits) in enumerate(sorted(by_conv.items(), key=lambda kv: int(kv[0][1:])), 1):
            conv = self._conv_by_id.get(conv_id)
            subject = self._describe(conv) if conv else conv_id
            ref = self._fact(
                f"pcap-cred-{n}", "pcap.credential", subject,
                {
                    "conv_id": conv_id, "kinds": sorted({h.kind for h in hits}), "frames": [h.frame for h in hits][:20],
                    "count": len(hits), "secret_lengths": [h.secret_length for h in hits][:20],
                },
            )  # fmt: skip
            self._finding(
                "PCAP-CRED-001", "Cleartext credentials sent over the network", Severity.HIGH, subject,
                [ref] + ([f"pcap-conv-{conv_id}"] if conv else []), 0.85,
            )  # fmt: skip

    def _scans(self) -> None:
        wide = [fan for fan in self.agg.fan_out if fan.ports >= self.SCAN_FAN_OUT or fan.hosts >= self.SCAN_FAN_OUT]
        for n, fan in enumerate(wide, 1):
            ref = self._fact(
                f"pcap-fanout-{n}", "pcap.fan_out", fan.src, {"src": fan.src, "hosts": fan.hosts, "ports": fan.ports}
            )
            self._finding(
                "PCAP-SCAN-001",
                "One source contacted a very wide range of ports or hosts",
                Severity.MEDIUM,
                fan.src,
                [ref],
                0.7,
            )

    @staticmethod
    def _entropy(text: str) -> float:
        counts = Counter(text)
        return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values()) if text else 0.0

    def _dns(self) -> None:
        queries = self.agg.dns_queries
        if not queries:
            return
        top = sorted(queries, key=lambda q: (-q.count, q.name))[: self.TOP_DNS_NAMES]
        self._fact(
            "pcap-dns-summary", "pcap.dns_summary", "capture",
            {"distinct_names": len(queries), "total_queries": sum(q.count for q in queries),
             "top": [[q.name, q.count] for q in top]},
        )  # fmt: skip
        by_base: dict[str, list[str]] = {}
        for q in queries:
            labels = [part for part in q.name.rstrip(".").split(".") if part]
            if len(labels) > 2:
                by_base.setdefault(".".join(labels[-2:]), []).append(labels[0])
        flagged = 0
        for base, firsts in sorted(by_base.items()):
            long_label = any(len(label) > self.DNS_LONG_LABEL for label in firsts)
            noisy = len(set(firsts)) >= self.DNS_MANY_SUBDOMAINS and (
                sum(self._entropy(label) for label in firsts) / len(firsts) > self.DNS_ENTROPY
            )
            if not (long_label or noisy):
                continue
            flagged += 1
            ref = self._fact(
                f"pcap-dns-{flagged}",
                "pcap.dns_tunnel_candidate",
                base,
                {"base": base, "distinct_subdomains": len(set(firsts)), "longest_label": max(len(x) for x in firsts)},
            )
            self._finding(
                "PCAP-DNS-001",
                "DNS names look like tunnelling or data exfiltration",
                Severity.MEDIUM,
                base,
                [ref],
                0.5,
                "Long or high-entropy subdomains under one parent domain.",
            )

    def _conversations(self) -> None:
        flagged = {h.conv_id for h in self.hits if h.reportable}
        ranked = sorted(self.agg.conversations, key=lambda c: (-c.bytes, c.conv_id))
        chosen = {c.conv_id for c in ranked[: self.MAX_CONVERSATION_FACTS]} | flagged
        for conv in self.agg.conversations:
            if conv.conv_id in chosen:
                self._fact(
                    f"pcap-conv-{conv.conv_id}", "pcap.conversation", self._describe(conv), conv.model_dump(mode="json")
                )
