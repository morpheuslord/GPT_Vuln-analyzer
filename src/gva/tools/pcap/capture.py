"""Streams a capture once and folds every packet into whole-capture aggregates.

Nothing here samples: the totals, protocol mix, top talkers and per-conversation
counters cover every packet read. The caps in ``PcapInput`` are bomb guards, and when
one is hit the aggregates say so (``truncated`` plus a warning).

The file is hostile input. Scapy never opens it by name: it reads through
``CaptureStream``, which decompresses gzip itself, counts every byte handed out against
``max_bytes`` (so a decompression bomb or a record that claims gigabytes stops early) and
remembers why it stopped, so a cut-off file is reported instead of passing silently.
"""

from __future__ import annotations

import gzip
import importlib
import ipaddress
import struct
import zlib
from collections import Counter
from pathlib import Path
from typing import IO, Any, ClassVar, NoReturn

from gva.core.progress_thread import ThreadProgress
from gva.errors import GVAError, ToolUnavailable
from gva.tools.pcap.aggregates import CaptureAggregates, Conversation, DnsQueryStat, FanOut, PayloadSample
from gva.tools.pcap.inputs import PcapInput

INSTALL_HINT = "pip install 'gva-analyzer[pcap]'"


class PcapError(GVAError):
    """The file is missing, empty or not a capture."""


class StreamStopped(OSError):
    """Raised inside Scapy's reads when the stream refuses more data.

    It is an ``OSError`` because Scapy turns those into a clean end of file; the reason
    is kept on the stream and reported by the reader.
    """


class CaptureStream:
    """A read-only, byte-counted view of a capture file, gzip-aware.

    ``problem`` says why reading stopped early (a cap, a damaged or cut-off file), or is
    ``None`` when the file ended cleanly.
    """

    # No real capture record comes close to this; a bigger read means a hostile length field.
    MAX_SINGLE_READ = 64 * 1024 * 1024

    def __init__(self, path: Path, max_bytes: int) -> None:
        self.name = path.name
        self.max_bytes = max_bytes
        self.consumed = 0
        self.problem: str | None = None
        self.capped = False
        self._raw = path.open("rb")
        try:
            compressed = self._raw.read(2) == b"\x1f\x8b"
            self._raw.seek(0)
        except OSError:
            self._raw.close()
            raise
        self._source: IO[bytes] | gzip.GzipFile = (
            gzip.GzipFile(fileobj=self._raw, mode="rb") if compressed else self._raw
        )

    def read(self, size: int | None = -1) -> bytes:
        if self.problem is not None:
            raise StreamStopped(self.problem)
        if size is None or size < 0 or size > self.MAX_SINGLE_READ:
            self._stop("a record claims an impossible length; the rest of the file was not read")
        if self.consumed + size > self.max_bytes:
            self.capped = True
            self._stop(f"max_bytes ({self.max_bytes}) reached; later packets are not counted")
        try:
            data = self._source.read(size)
        except (OSError, EOFError, zlib.error) as exc:
            self._stop(f"capture data is damaged after {self.consumed} bytes ({type(exc).__name__})")
        self.consumed += len(data)
        if 0 < len(data) < size:
            # A record was cut short: the file ends in the middle of a packet.
            self.problem = f"capture is cut off after {self.consumed} bytes; the last packet is partial"
        return data

    def _stop(self, reason: str) -> NoReturn:
        self.problem = reason
        raise StreamStopped(reason)

    def close(self) -> None:
        try:
            if self._source is not self._raw:
                self._source.close()
        finally:
            self._raw.close()


class CaptureReader:
    """Reads one capture file and returns its aggregates and a few payload slices."""

    SERVICES: ClassVar[dict[int, str]] = {
        20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
        123: "ntp", 143: "imap", 161: "snmp", 443: "https", 445: "smb", 587: "smtp", 3306: "mysql", 3389: "rdp",
        5432: "postgres", 8080: "http-alt",
    }  # fmt: skip
    PACKET_SAMPLE_BYTES = 4096
    CONVERSATION_SAMPLE_BYTES = 256 * 1024
    TOTAL_SAMPLE_BYTES = 32 * 1024 * 1024
    FAN_OUT_TRACKED_SOURCES = 10_000
    FAN_OUT_TRACKED_PAIRS = 1_000
    MAX_DNS_NAMES = 50_000
    MAX_ARP_IPS = 50_000
    MAX_MACS_PER_IP = 16
    MAX_TRACKED_ADDRESSES = 1_000_000
    MAX_WARNINGS = 20
    MAX_PACKET_WARNINGS = 5  # undecodable packets warned one by one; the rest are summed up at the end
    # Crash barriers around Scapy: a damaged file or an odd packet is counted, never fatal. Scapy's own
    # exception type is added at run time, because Scapy is an optional install.
    READ_ERRORS: ClassVar[tuple[type[Exception], ...]] = (OSError, EOFError, ValueError, struct.error, zlib.error)
    PACKET_ERRORS: ClassVar[tuple[type[Exception], ...]] = (
        ValueError, KeyError, IndexError, TypeError, AttributeError, OverflowError, struct.error,
    )  # fmt: skip
    LOAD_ERRORS: ClassVar[tuple[type[Exception], ...]] = (OSError, ValueError, AttributeError, RuntimeError, KeyError)

    def __init__(self, inputs: PcapInput, *, progress: ThreadProgress | None = None) -> None:
        # Progress shows the file name and counts; no address, port or payload goes out this way.
        self.progress = progress or ThreadProgress()
        try:
            importlib.import_module("scapy.all")  # registers every layer and link type
            scapy_error: type[Exception] = importlib.import_module("scapy.error").Scapy_Exception
        except ImportError as exc:
            raise ToolUnavailable(f"The pcap tool needs Scapy. Install it with: {INSTALL_HINT}", INSTALL_HINT) from exc
        except self.LOAD_ERRORS as exc:  # Scapy can fail on odd hosts (routes, interfaces); never crash on that
            raise ToolUnavailable(f"Scapy failed to load ({type(exc).__name__}).", INSTALL_HINT) from exc
        self._read_errors = (*self.READ_ERRORS, scapy_error)
        self._packet_errors = (*self.PACKET_ERRORS, scapy_error)
        self.inputs = inputs
        self._reset()

    def _reset(self) -> None:
        self.agg = CaptureAggregates()
        self.samples: list[PayloadSample] = []
        self._convs: dict[tuple[Any, ...], Conversation] = {}
        self._sample_budget: dict[str, int] = {}
        self._sampled_total = 0
        self._talkers: Counter[str] = Counter()
        self._ports: Counter[str] = Counter()
        self._protos: Counter[str] = Counter()
        self._ips: set[str] = set()
        self._arp: dict[str, set[str]] = {}
        self._dns: dict[tuple[str, str], DnsQueryStat] = {}
        self._fan: dict[str, tuple[set[str], set[int]]] = {}
        self._overflow = 0
        self._fold_errors = 0

    def read(self) -> tuple[CaptureAggregates, list[PayloadSample]]:
        """Stream the whole file. Raises ``PcapError`` when it cannot be a capture at all."""
        from scapy.utils import PcapReader

        self._reset()
        path = self._check_path(self.inputs.path)
        self.agg.file_name = self.inputs.path.name
        self.agg.file_bytes = path.stat().st_size
        self.progress.stage(f"pcap: reading {path.name}", file=path.name)
        try:
            stream = CaptureStream(path, self.inputs.max_bytes)
        except OSError as exc:
            raise PcapError(f"cannot open {path.name}: {exc.strerror or type(exc).__name__}") from exc
        try:
            try:
                # scapy's hints say a file name, but PcapReader also reads an open binary file like this one.
                reader = PcapReader(stream)  # type: ignore[arg-type]
            except Exception as exc:
                reason = stream.problem or "not a pcap or pcapng capture"
                raise PcapError(f"{path.name} is not a readable capture: {reason}") from exc
            try:
                self._stream(reader)
            finally:
                reader.close()
        finally:
            stream.close()
        if stream.problem is not None:
            self._truncate(stream.problem)
        return self._finish(), self.samples

    def _check_path(self, path: Path) -> Path:
        """Refuse what is not a regular, non-empty file. Symlinks are followed to their target."""
        try:
            resolved = path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise PcapError(f"no such file: {path.name}") from exc
        if not resolved.is_file():
            raise PcapError(f"not a regular file: {path.name}")  # folders, devices and pipes are refused
        if resolved.stat().st_size < 4:
            raise PcapError(f"{path.name} is too small to be a capture")
        return resolved

    def _stream(self, reader: Any) -> None:
        index = 0
        iterator = iter(reader)
        with (
            self.progress.task("packets", None, "packets") as packets,
            self.progress.task("flows", None, "flows") as flows,
        ):
            while True:
                try:
                    pkt = next(iterator)
                except StopIteration:
                    break
                except self._read_errors as exc:  # a damaged tail keeps what was read so far
                    self._truncate(f"capture damaged after packet {index}: {type(exc).__name__}")
                    break
                if index >= self.inputs.max_packets:
                    self._truncate(f"max_packets ({self.inputs.max_packets}) reached; later packets are not counted")
                    break
                index += 1
                try:
                    self._fold(pkt, index)
                except self._packet_errors as exc:  # one odd packet is counted, not fatal
                    self._fold_errors += 1
                    self.agg.unparsed_packets += 1
                    if self._fold_errors <= self.MAX_PACKET_WARNINGS:
                        self.progress.warning(f"pcap: packet {index} could not be decoded ({type(exc).__name__})")
                packets.set(index)
                flows.set(len(self._convs))
            packets.done(f"{self.agg.unparsed_packets} undecodable" if self.agg.unparsed_packets else "")
            flows.done(f"{self._overflow} packets past the flow cap" if self._overflow else "")
        self.agg.packets = index

    def _truncate(self, warning: str) -> None:
        self.agg.truncated = True
        self._warn(warning)

    def _warn(self, warning: str) -> None:
        if len(self.agg.warnings) < self.MAX_WARNINGS and warning not in self.agg.warnings:
            self.agg.warnings.append(warning)
            self.progress.warning(f"pcap: {warning}")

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
        elif pkt.haslayer(ICMP) or getattr(ip, "nh", None) == 58:  # ICMP or ICMPv6
            proto, l4 = "icmp", None
        else:
            proto, l4 = "other", None
        self._protos[proto] += 1
        sport = int(l4.sport) if l4 is not None else None
        dport = int(l4.dport) if l4 is not None else None
        src, dst = str(ip.src), str(ip.dst)
        self._count_addresses(src, dst, size)
        if dport is not None:
            self._ports[f"{proto}/{dport}"] += 1
            self._fold_fan_out(src, dst, dport)
        flags = str(l4.flags) if proto == "tcp" else ""
        conv = self._conversation(proto, src, sport, dst, dport, frame, ts, size, flags)
        if flags:
            for flag in flags:
                if flag not in conv.flags_seen:
                    conv.flags_seen.append(flag)
        if l4 is not None and pkt.haslayer("Raw"):
            self._sample(conv, src, sport, bytes(pkt["Raw"].load), frame)
        if proto == "udp" and dport == 53 and pkt.haslayer("DNSQR"):
            self._fold_dns(pkt, frame)

    def _count_addresses(self, src: str, dst: str, size: int) -> None:
        """Distinct addresses and bytes per source. Past the tracking cap new addresses are only warned about."""
        for address in (src, dst):
            if address not in self._ips:
                if len(self._ips) >= self.MAX_TRACKED_ADDRESSES:
                    self._warn(f"more than {self.MAX_TRACKED_ADDRESSES} distinct addresses; address counts are a floor")
                    continue
                self._ips.add(address)
        if src in self._talkers or len(self._talkers) < self.MAX_TRACKED_ADDRESSES:
            self._talkers[src] += size

    def _server_first(self, flags: str, sport: int | None, dport: int | None) -> bool:
        """Whether the first packet seen of a conversation came from the server side.

        A SYN says who opened the connection; otherwise a well-known source port talking to
        an unknown or ephemeral one means the capture started with the server's reply.
        """
        if "S" in flags:
            return "A" in flags
        if sport is None or dport is None:
            return False
        if sport in self.SERVICES and dport not in self.SERVICES:
            return True
        return sport < 1024 <= dport

    def _conversation(
        self,
        proto: str,
        src: str,
        sport: int | None,
        dst: str,
        dport: int | None,
        frame: int,
        ts: float,
        size: int,
        flags: str = "",
    ) -> Conversation:
        ends = sorted([(src, sport or 0), (dst, dport or 0)])
        key = (proto, ends[0], ends[1])
        conv = self._convs.get(key)
        if conv is None:
            if self._server_first(flags, sport, dport):
                # Keep the client as ``src`` so "c2s" and "s2c" mean what they say.
                src, sport, dst, dport = dst, dport, src, sport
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
        """Keep the first bytes of each packet, within per-conversation and whole-capture budgets."""
        if conv.conv_id == "overflow" or not load:
            return
        used = self._sample_budget.get(conv.conv_id, 0)
        room = min(self.CONVERSATION_SAMPLE_BYTES - used, self.TOTAL_SAMPLE_BYTES - self._sampled_total)
        if room <= 0:
            return
        data = load[: min(self.PACKET_SAMPLE_BYTES, room)]
        self._sample_budget[conv.conv_id] = used + len(data)
        self._sampled_total += len(data)
        direction = "c2s" if (src, sport) == (conv.src, conv.sport) else "s2c"
        self.samples.append(PayloadSample(conv_id=conv.conv_id, frame=frame, direction=direction, data=data))

    def _fold_arp(self, arp: Any) -> None:
        ip, mac = str(arp.psrc), str(arp.hwsrc)
        if arp.op == 1:
            self.agg.arp_requests += 1
        if ip == str(arp.pdst):
            self.agg.arp_gratuitous += 1
        try:
            probe = ipaddress.ip_address(ip).is_unspecified
        except ValueError:
            probe = False  # not an IP at all: keep it as a binding, as before
        if probe:
            return  # ARP probes (RFC 5227) claim no address, so they bind nothing
        macs = self._arp.get(ip)
        if macs is None:
            if len(self._arp) >= self.MAX_ARP_IPS:
                return
            macs = self._arp[ip] = set()
        if len(macs) < self.MAX_MACS_PER_IP:
            macs.add(mac)

    def _fold_dns(self, pkt: Any, frame: int) -> None:
        from scapy.layers.dns import DNSQR

        qr = pkt[DNSQR]
        name = qr.qname.decode("utf-8", "replace") if isinstance(qr.qname, bytes) else str(qr.qname)
        key = (name[:255], qr.sprintf("%qtype%"))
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
            entry = self._fan[src] = (set(), set())
        hosts, ports = entry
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
            self._warn(f"{self._overflow} packets belong to conversations past the cap and are only counted")
        if self._fold_errors:
            self._warn(f"{self._fold_errors} packets could not be decoded and are counted as unparsed")
        if self._sampled_total >= self.TOTAL_SAMPLE_BYTES:
            self._warn("payload sampling budget used up; later payloads are counted but not kept for lookups")
        agg.proto_counts = counts
        agg.top_talkers = sorted(self._talkers.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
        agg.port_counts = dict(self._ports)
        agg.unique_ips = len(self._ips)
        agg.conversations = list(self._convs.values())
        agg.arp_bindings = {ip: sorted(macs) for ip, macs in self._arp.items()}
        agg.dns_queries = list(self._dns.values())
        agg.fan_out = [FanOut(src=s, hosts=len(h), ports=len(p)) for s, (h, p) in self._fan.items()]
        return agg
