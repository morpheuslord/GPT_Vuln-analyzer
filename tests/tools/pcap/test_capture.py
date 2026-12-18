import gzip
import struct
from pathlib import Path

import pytest

from gva.tools.pcap.capture import CaptureReader, PcapError
from gva.tools.pcap.inputs import PcapInput

pytest.importorskip("scapy")  # the capture builder needs the optional pcap extra
from tests.fixtures.pcap.builder import MAC_A, MAC_B, PcapBuilder


def read(path: Path, **kw: object):
    return CaptureReader(PcapInput(path=path, **kw)).read()


def test_totals_cover_every_packet(tmp_path: Path) -> None:
    b = PcapBuilder(step=0.001)
    for i in range(3000):
        b.udp("10.0.0.1", "10.0.0.2", 1000 + i % 5, 9999, b"x")
    agg, _ = read(b.write(tmp_path / "a.pcap"))
    assert agg.packets == 3000
    assert agg.conversations[-1].last_frame <= 3000
    assert max(c.last_frame for c in agg.conversations) == 3000
    assert not agg.truncated


def test_duration_and_proto_mix(tmp_path: Path) -> None:
    b = PcapBuilder(step=1.0)
    b.tcp_session("10.0.0.1", "10.0.0.2", 5000, 80, b"GET / HTTP/1.1\r\n\r\n").udp("10.0.0.1", "10.0.0.2", 1, 2, b"z")
    agg, _ = read(b.write(tmp_path / "a.pcap"))
    assert agg.duration == pytest.approx(len(b.packets) - 1)
    assert agg.proto_counts["tcp"] == 4 and agg.proto_counts["udp"] == 1


def test_top_talkers_by_bytes_order(tmp_path: Path) -> None:
    b = PcapBuilder()
    b.udp("10.0.0.1", "10.0.0.9", 1, 2, b"a" * 10).udp("10.0.0.2", "10.0.0.9", 1, 2, b"a" * 900)
    agg, _ = read(b.write(tmp_path / "a.pcap"))
    assert agg.top_talkers[0][0] == "10.0.0.2"


def test_conversations_have_one_based_frame_ranges(tmp_path: Path) -> None:
    b = PcapBuilder()
    b.udp("10.0.0.1", "10.0.0.2", 1, 2, b"a").tcp_session("10.0.0.3", "10.0.0.4", 5000, 22, b"SSH")
    agg, _ = read(b.write(tmp_path / "a.pcap"))
    tcp = next(c for c in agg.conversations if c.proto == "tcp")
    assert (tcp.first_frame, tcp.last_frame, tcp.packets) == (2, 5, 4)
    assert tcp.service == "ssh" and tcp.conv_id.startswith("c")


def test_reverse_direction_joins_same_conversation(tmp_path: Path) -> None:
    b = PcapBuilder().tcp_session("10.0.0.1", "10.0.0.2", 5000, 80, b"a", b"b")
    agg, _ = read(b.write(tmp_path / "a.pcap"))
    assert len(agg.conversations) == 1


def test_arp_bindings_collected(tmp_path: Path) -> None:
    b = PcapBuilder().arp(2, "10.0.0.5", MAC_A, "10.0.0.1").arp(1, "10.0.0.5", MAC_B, "10.0.0.1")
    agg, _ = read(b.write(tmp_path / "a.pcap"))
    assert sorted(agg.arp_bindings["10.0.0.5"]) == [MAC_A, MAC_B]


def test_dns_queries_counted_per_name(tmp_path: Path) -> None:
    b = (
        PcapBuilder()
        .dns_query("10.0.0.1", "example.com")
        .dns_query("10.0.0.1", "example.com")
        .dns_query("10.0.0.1", "a.b.c")
    )
    agg, _ = read(b.write(tmp_path / "a.pcap"))
    stats = {d.name: d.count for d in agg.dns_queries}
    assert stats == {"example.com.": 2, "a.b.c.": 1}


def test_eapol_counted(tmp_path: Path) -> None:
    agg, _ = read(PcapBuilder().eapol().write(tmp_path / "a.pcap"))
    assert agg.eapol_packets == 1


def test_pcapng_read(tmp_path: Path) -> None:
    b = PcapBuilder().udp("10.0.0.1", "10.0.0.2", 1, 2, b"a")
    agg, _ = read(b.write(tmp_path / "a.pcapng", ng=True))
    assert agg.packets == 1


def test_payload_samples_have_direction_and_cap(tmp_path: Path) -> None:
    b = PcapBuilder().tcp_session("10.0.0.1", "10.0.0.2", 5000, 80, b"A" * 10_000, b"B")
    _, samples = read(b.write(tmp_path / "a.pcap"))
    c2s = [s for s in samples if s.direction == "c2s"]
    assert c2s and len(c2s[0].data) <= 4096
    assert any(s.direction == "s2c" for s in samples)


def test_empty_file_raises(tmp_path: Path) -> None:
    p = tmp_path / "e.pcap"
    p.write_bytes(b"")
    with pytest.raises(PcapError):
        read(p)


def test_one_byte_file_raises(tmp_path: Path) -> None:
    p = tmp_path / "e.pcap"
    p.write_bytes(b"\xd4")
    with pytest.raises(PcapError):
        read(p)


def test_garbage_file_not_a_capture(tmp_path: Path) -> None:
    p = tmp_path / "g.pcap"
    p.write_bytes(b"this is definitely not a capture file at all" * 10)
    with pytest.raises(PcapError):
        read(p)


def test_missing_file_and_directory(tmp_path: Path) -> None:
    with pytest.raises(PcapError):
        read(tmp_path / "nope.pcap")
    with pytest.raises(PcapError):
        read(tmp_path)


def test_global_header_only_is_valid_and_empty(tmp_path: Path) -> None:
    p = tmp_path / "h.pcap"
    p.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    agg, _ = read(p)
    assert agg.packets == 0 and agg.duration == 0


def test_cut_off_capture_keeps_what_was_read(tmp_path: Path) -> None:
    b = PcapBuilder()
    for _i in range(10):
        b.udp("10.0.0.1", "10.0.0.2", 1, 2, b"abcdef" * 5)
    p = b.write(tmp_path / "t.pcap")
    p.write_bytes(p.read_bytes()[:-20])
    agg, _ = read(p)
    # Depending on how the cut lands, the last packet is dropped quietly or reported; either way the rest is counted.
    assert 8 <= agg.packets <= 10
    assert agg.packets == sum(c.packets for c in agg.conversations)
    if agg.truncated:
        assert agg.warnings


def test_max_packets_cap_flags_truncated(tmp_path: Path) -> None:
    b = PcapBuilder()
    for _ in range(50):
        b.udp("10.0.0.1", "10.0.0.2", 1, 2, b"a")
    agg, _ = read(b.write(tmp_path / "a.pcap"), max_packets=20)
    assert agg.packets == 20 and agg.truncated and any("max_packets" in w for w in agg.warnings)


def test_max_bytes_cap_aborts_decompression_bomb(tmp_path: Path) -> None:
    b = PcapBuilder()
    for _ in range(200):
        b.udp("10.0.0.1", "10.0.0.2", 1, 2, b"\x00" * 1000)
    raw = b.write(tmp_path / "a.pcap").read_bytes()
    gz = tmp_path / "a.pcap.gz"
    gz.write_bytes(gzip.compress(raw))
    agg, _ = read(gz, max_bytes=20_000)
    assert agg.truncated and agg.packets < 200


def test_conversation_cap_counts_overflow(tmp_path: Path) -> None:
    b = PcapBuilder()
    for i in range(30):
        b.udp("10.0.0.1", "10.0.0.2", 1000 + i, 53, b"a")
    agg, _ = read(b.write(tmp_path / "a.pcap"), max_conversations=10)
    assert len(agg.conversations) == 10
    assert agg.proto_counts["overflow_conversations"] == 20
    assert agg.packets == 30


def test_fan_out_counts_distinct_ports(tmp_path: Path) -> None:
    b = PcapBuilder()
    for port in range(1, 121):
        b.tcp_packet("10.0.0.9", "10.0.0.1", 4444, port, flags="S")
    agg, _ = read(b.write(tmp_path / "a.pcap"))
    assert next(f for f in agg.fan_out if f.src == "10.0.0.9").ports == 120


def test_arp_probes_from_unspecified_address_bind_nothing(tmp_path: Path) -> None:
    # RFC 5227 probes all claim 0.0.0.0; many hosts probing must not look like one IP with many MACs.
    b = PcapBuilder().arp(1, "0.0.0.0", MAC_A, "10.0.0.5").arp(1, "0.0.0.0", MAC_B, "10.0.0.6")
    agg, _ = read(b.write(tmp_path / "a.pcap"))
    assert "0.0.0.0" not in agg.arp_bindings and agg.arp_requests == 2


def test_macs_per_ip_are_capped(tmp_path: Path) -> None:
    b = PcapBuilder()
    for i in range(40):
        b.arp(2, "10.0.0.5", f"aa:aa:aa:aa:aa:{i:02x}", "10.0.0.1")
    agg, _ = read(b.write(tmp_path / "a.pcap"))
    assert len(agg.arp_bindings["10.0.0.5"]) == 16


def test_capture_starting_with_server_reply_keeps_client_as_source(tmp_path: Path) -> None:
    b = PcapBuilder()
    b.tcp_packet("10.0.0.2", "10.0.0.1", 80, 50000, b"HTTP/1.1 200 OK\r\n\r\n")  # returns the packet, not b
    agg, samples = read(b.write(tmp_path / "a.pcap"))
    conv = agg.conversations[0]
    assert (conv.src, conv.dport, conv.service) == ("10.0.0.1", 80, "http")
    assert samples[0].direction == "s2c"


def pcap_header() -> bytes:
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def test_record_claiming_four_gigabytes_is_bounded(tmp_path: Path) -> None:
    p = tmp_path / "huge.pcap"
    p.write_bytes(pcap_header() + struct.pack("<IIII", 1, 0, 0xFFFFFFF0, 60) + b"\x00" * 200)
    agg, _ = read(p)
    assert agg.truncated and agg.warnings and agg.packets <= 1


def test_pcapng_block_claiming_four_gigabytes_is_refused(tmp_path: Path) -> None:
    shb = struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    p = tmp_path / "huge.pcapng"
    p.write_bytes(shb + struct.pack("<II", 6, 0xFFFFFFF0) + b"\x00" * 100)
    agg, _ = read(p)
    assert agg.truncated and agg.packets == 0
    assert any("impossible length" in w for w in agg.warnings)


def test_gzip_cut_off_mid_stream_keeps_what_was_read(tmp_path: Path) -> None:
    b = PcapBuilder()
    for _ in range(300):
        b.udp("10.0.0.1", "10.0.0.2", 1, 2, bytes(range(256)))
    gz = tmp_path / "cut.pcap.gz"
    gz.write_bytes(gzip.compress(b.write(tmp_path / "a.pcap").read_bytes())[:-200])
    agg, _ = read(gz)
    assert agg.truncated and 0 < agg.packets < 300


def test_gzip_wrapped_garbage_is_not_a_capture(tmp_path: Path) -> None:
    p = tmp_path / "g.pcap.gz"
    p.write_bytes(gzip.compress(b"\x00" * 100_000))
    with pytest.raises(PcapError):
        read(p)


def test_fifo_is_refused_without_blocking(tmp_path: Path) -> None:
    import os

    fifo = tmp_path / "pipe.pcap"
    os.mkfifo(fifo)
    with pytest.raises(PcapError):
        read(fifo)


def test_symlink_to_capture_is_followed(tmp_path: Path) -> None:
    import os

    real = PcapBuilder().udp("10.0.0.1", "10.0.0.2", 1, 2, b"a").write(tmp_path / "real.pcap")
    link = tmp_path / "link.pcap"
    os.symlink(real, link)
    agg, _ = read(link)
    assert agg.packets == 1


def test_symlink_loop_is_an_error_not_a_hang(tmp_path: Path) -> None:
    import os

    os.symlink(tmp_path / "b.pcap", tmp_path / "a.pcap")
    os.symlink(tmp_path / "a.pcap", tmp_path / "b.pcap")
    with pytest.raises(PcapError):
        read(tmp_path / "a.pcap")


def test_payload_sampling_has_a_whole_capture_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(CaptureReader, "TOTAL_SAMPLE_BYTES", 10_000)
    b = PcapBuilder()
    for i in range(20):
        b.tcp_packet("10.0.0.1", "10.0.0.2", 40000 + i, 80, b"x" * 1000)
    agg, samples = read(b.write(tmp_path / "a.pcap"))
    assert sum(len(s.data) for s in samples) <= 10_000 and agg.packets == 20
    assert any("sampling budget" in w for w in agg.warnings)
