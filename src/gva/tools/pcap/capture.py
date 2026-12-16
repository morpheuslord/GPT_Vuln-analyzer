"""Streams a capture once and folds every packet into whole-capture aggregates.

Nothing here samples: the totals, protocol mix, top talkers and per-conversation
counters cover every packet read. The caps in ``PcapInput`` are bomb guards, and when
one is hit the aggregates say so (``truncated`` plus a warning).
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from gva.errors import GVAError, ToolUnavailable
from gva.tools.pcap.aggregates import CaptureAggregates, Conversation, DnsQueryStat, FanOut, PayloadSample
from gva.tools.pcap.inputs import PcapInput


class PcapError(GVAError):
    """The file is missing, empty or not a capture."""


class CaptureReader:
    """Reads one capture file and returns its aggregates and a few payload slices."""

    SERVICES = {
        20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
        123: "ntp", 143: "imap", 161: "snmp", 443: "https", 445: "smb", 3306: "mysql", 3389: "rdp",
        5432: "postgres", 8080: "http-alt",
    }  # fmt: skip
    PACKET_SAMPLE_BYTES = 4096
    CONVERSATION_SAMPLE_BYTES = 256 * 1024
    FAN_OUT_TRACKED_SOURCES = 10_000
    FAN_OUT_TRACKED_PAIRS = 1_000
    MAX_DNS_NAMES = 50_000
    MAX_ARP_IPS = 50_000

    def __init__(self, inputs: PcapInput) -> None:
        try:
            import scapy.all  # noqa: F401
        except ImportError as exc:
            raise ToolUnavailable(
                "the pcap tool needs Scapy", install_hint="pip install 'gpt-vuln-analyzer[pcap]'"
            ) from exc
        self.inputs = inputs
        self._reset()

    def _reset(self) -> None:
        self.agg = CaptureAggregates()
        self.samples: list[PayloadSample] = []
        self._convs: dict[tuple[Any, ...], Conversation] = {}
        self._sample_budget: dict[str, int] = {}
        self._talkers: Counter[str] = Counter()
        self._ports: Counter[str] = Counter()
        self._protos: Counter[str] = Counter()
        self._ips: set[str] = set()
        self._arp: dict[str, set[str]] = {}
        self._dns: dict[tuple[str, str], DnsQueryStat] = {}
        self._fan: dict[str, tuple[set[tuple[str, int]], set[str], set[int]]] = {}
        self._overflow = 0
        self._processed_bytes = 0

    def read(self) -> tuple[CaptureAggregates, list[PayloadSample]]:
        """Stream the whole file. Raises ``PcapError`` when it cannot be a capture at all."""
        from scapy.utils import PcapReader

        self._reset()
        path = self._check_path(self.inputs.path)
        try:
            reader = PcapReader(str(path))
        except Exception as exc:
            raise PcapError(f"{path.name} is not a readable capture: {exc}") from exc
        try:
            self._stream(reader)
        finally:
            reader.close()
        return self._finish(), self.samples

    def _check_path(self, path: Path) -> Path:
        if not path.exists():
            raise PcapError(f"no such file: {path}")
        if not path.is_file():
            raise PcapError(f"not a file: {path}")
        if path.stat().st_size < 4:
            raise PcapError(f"{path.name} is too small to be a capture")
        return path

    def _stream(self, reader: Any) -> None:
        index = 0
        try:
            for pkt in reader:
                index += 1
                if index > self.inputs.max_packets:
                    self._truncate(f"max_packets ({self.inputs.max_packets}) reached; later packets are not counted")
                    index -= 1
                    break
                self._processed_bytes += len(pkt)
                if self._processed_bytes > self.inputs.max_bytes:
                    self._truncate(f"max_bytes ({self.inputs.max_bytes}) reached; later packets are not counted")
                    index -= 1
                    break
                self._fold(pkt, index)
        except Exception as exc:  # a cut-off or damaged tail keeps what was read so far
            self._truncate(f"capture damaged after packet {index}: {type(exc).__name__}")
        self.agg.packets = index

    def _truncate(self, warning: str) -> None:
        self.agg.truncated = True
        self.agg.warnings.append(warning)

    def _fold(self, pkt: Any, frame: int) -> None:
        from scapy.layers.inet import ICMP, IP, TCP, UDP
        from scapy.layers.inet6 import IPv6
        from scapy.layers.l2 import ARP

        ts = float(pkt.time)
        size = len(pkt)
        if frame == 1:
            self.agg.first_ts = ts
        self.agg.last_ts = max(self.agg.last_ts, ts)
        self.agg.bytes += size
        if pkt.haslayer(ARP):
            self._protos["arp"] += 1
            self._fold_arp(pkt[ARP])
            return
        if pkt.haslayer("EAPOL"):
            self.agg.eapol_packets += 1
            self._protos["eapol"] += 1
            return
        ip = pkt[IP] if pkt.haslayer(IP) else pkt[IPv6] if pkt.haslayer(IPv6) else None
        if ip is None:
            self._protos["other"] += 1
            self.agg.unparsed_packets += 1
            return
        if pkt.haslayer(TCP):
            proto, l4 = "tcp", pkt[TCP]
        elif pkt.haslayer(UDP):
            proto, l4 = "udp", pkt[UDP]
        elif pkt.haslayer(ICMP):
            proto, l4 = "icmp", None
        else:
            proto, l4 = "other", None
        self._protos[proto] += 1
        sport = int(l4.sport) if l4 is not None else None
        dport = int(l4.dport) if l4 is not None else None
        src, dst = str(ip.src), str(ip.dst)
        self._ips.update((src, dst))
        self._talkers[src] += size
        if dport is not None:
            self._ports[f"{proto}/{dport}"] += 1
            self._fold_fan_out(src, dst, dport)
        conv = self._conversation(proto, src, sport, dst, dport, frame, ts, size)
        if proto == "tcp":
            flags = str(l4.flags)
            for flag in flags:
                if flag not in conv.flags_seen:
                    conv.flags_seen.append(flag)
        if l4 is not None and pkt.haslayer("Raw") and conv is not None:
            self._sample(conv, src, sport, bytes(pkt["Raw"].load), frame)
        if proto == "udp" and dport == 53 and pkt.haslayer("DNSQR"):
            self._fold_dns(pkt, frame)

    def _conversation(
        self, proto: str, src: str, sport: int | None, dst: str, dport: int | None, frame: int, ts: float, size: int
    ) -> Conversation:
        ends = sorted([(src, sport or 0), (dst, dport or 0)])
        key = (proto, ends[0], ends[1])
        conv = self._convs.get(key)
        if conv is None:
            if len(self._convs) >= self.inputs.max_conversations:
                self._overflow += 1
                return Conversation(
                    conv_id="overflow", proto=proto, src=src, dst=dst, first_frame=frame, last_frame=frame,
                    first_ts=ts, last_ts=ts,
                )  # fmt: skip
            service = self.SERVICES.get(dport or -1) or self.SERVICES.get(sport or -1)
            conv = Conversation(
                conv_id=f"c{len(self._convs) + 1}", proto=proto, src=src, sport=sport, dst=dst, dport=dport,
                first_frame=frame, last_frame=frame, first_ts=ts, last_ts=ts, service=service,
            )  # fmt: skip
            self._convs[key] = conv
        conv.packets += 1
        conv.bytes += size
        conv.last_frame = frame
        conv.last_ts = max(conv.last_ts, ts)
        return conv

    def _sample(self, conv: Conversation, src: str, sport: int | None, load: bytes, frame: int) -> None:
        if conv.conv_id == "overflow":
            return
        used = self._sample_budget.get(conv.conv_id, 0)
        room = self.CONVERSATION_SAMPLE_BYTES - used
        if room <= 0 or not load:
            return
        data = load[: min(self.PACKET_SAMPLE_BYTES, room)]
        self._sample_budget[conv.conv_id] = used + len(data)
        direction = "c2s" if (src, sport) == (conv.src, conv.sport) else "s2c"
        self.samples.append(PayloadSample(conv_id=conv.conv_id, frame=frame, direction=direction, data=data))

    def _fold_arp(self, arp: Any) -> None:
        ip, mac = str(arp.psrc), str(arp.hwsrc)
        if arp.op == 1:
            self.agg.arp_requests += 1
        if str(arp.psrc) == str(arp.pdst):
            self.agg.arp_gratuitous += 1
        if ip in self._arp or len(self._arp) < self.MAX_ARP_IPS:
            self._arp.setdefault(ip, set()).add(mac)

    def _fold_dns(self, pkt: Any, frame: int) -> None:
        from scapy.layers.dns import DNSQR

        qr = pkt[DNSQR]
        name = qr.qname.decode("utf-8", "replace") if isinstance(qr.qname, bytes) else str(qr.qname)
        key = (name, qr.sprintf("%qtype%"))
        stat = self._dns.get(key)
        if stat is None:
            if len(self._dns) >= self.MAX_DNS_NAMES:
                return
            self._dns[key] = DnsQueryStat(name=key[0], qtype=key[1], count=1, first_frame=frame)
        else:
            stat.count += 1

    def _fold_fan_out(self, src: str, dst: str, dport: int) -> None:
        entry = self._fan.get(src)
        if entry is None:
            if len(self._fan) >= self.FAN_OUT_TRACKED_SOURCES:
                return
            entry = self._fan[src] = (set(), set(), set())
        pairs, hosts, ports = entry
        if len(hosts) < self.FAN_OUT_TRACKED_PAIRS:
            hosts.add(dst)
        if len(ports) < self.FAN_OUT_TRACKED_PAIRS:
            ports.add(dport)

    def _finish(self) -> CaptureAggregates:
        agg = self.agg
        agg.duration = max(0.0, agg.last_ts - agg.first_ts) if agg.packets else 0.0
        counts = dict(self._protos)
        if self._overflow:
            counts["overflow_conversations"] = self._overflow
            agg.warnings.append(f"{self._overflow} packets belong to conversations past the cap and are only counted")
        agg.proto_counts = counts
        agg.top_talkers = self._talkers.most_common(10)
        agg.port_counts = dict(self._ports)
        agg.unique_ips = sorted(self._ips)
        agg.conversations = list(self._convs.values())
        agg.arp_bindings = {ip: sorted(macs) for ip, macs in self._arp.items()}
        agg.dns_queries = list(self._dns.values())
        agg.fan_out = [FanOut(src=s, hosts=len(h), ports=len(p)) for s, (_, h, p) in self._fan.items()]
        return agg
