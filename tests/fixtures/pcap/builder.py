"""Builds small, deterministic capture files for the pcap tests. Needs Scapy."""

from __future__ import annotations

from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.eap import EAPOL
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw
from scapy.utils import wrpcap, wrpcapng

MAC_A = "aa:aa:aa:aa:aa:01"
MAC_B = "bb:bb:bb:bb:bb:02"


class PcapBuilder:
    """Collects packets with steadily increasing timestamps, then writes them out."""

    def __init__(self, start: float = 1_700_000_000.0, step: float = 0.01) -> None:
        self.packets: list[Packet] = []
        self._clock = start
        self._step = step

    def _add(self, pkt: Packet) -> Packet:
        pkt.time = self._clock
        self._clock += self._step
        self.packets.append(pkt)
        return pkt

    def tcp_packet(self, src: str, dst: str, sport: int, dport: int, payload: bytes = b"", flags: str = "PA") -> Packet:
        pkt = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
        if payload:
            pkt = pkt / Raw(payload)
        return self._add(pkt)

    def tcp_session(
        self, src: str, dst: str, sport: int, dport: int, c2s: bytes = b"", s2c: bytes = b""
    ) -> PcapBuilder:
        self.tcp_packet(src, dst, sport, dport, flags="S")
        self.tcp_packet(dst, src, dport, sport, flags="SA")
        if c2s:
            self.tcp_packet(src, dst, sport, dport, c2s)
        if s2c:
            self.tcp_packet(dst, src, dport, sport, s2c)
        self.tcp_packet(src, dst, sport, dport, flags="FA")
        return self

    def udp(self, src: str, dst: str, sport: int, dport: int, payload: bytes = b"") -> PcapBuilder:
        self._add(Ether() / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(payload))
        return self

    def dns_query(self, src: str, name: str, resolver: str = "10.0.0.53", qtype: str = "A") -> PcapBuilder:
        self._add(
            Ether()
            / IP(src=src, dst=resolver)
            / UDP(sport=40000, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=name, qtype=qtype))
        )
        return self

    def arp(self, op: int, psrc: str, hwsrc: str, pdst: str) -> PcapBuilder:
        self._add(Ether(src=hwsrc) / ARP(op=op, psrc=psrc, hwsrc=hwsrc, pdst=pdst))
        return self

    def eapol(self) -> PcapBuilder:
        self._add(Ether(type=0x888E) / EAPOL())
        return self

    def write(self, path: Path, ng: bool = False) -> Path:
        (wrpcapng if ng else wrpcap)(str(path), self.packets)
        return path
