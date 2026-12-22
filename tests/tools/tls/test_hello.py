"""The ClientHello probe: what it sends, and how it reads every kind of answer."""

from __future__ import annotations

import struct

import pytest

from gva.tools.tls.hello import READ_LIMIT, SUITES, AnswerReader, HelloError, client_hello
from tests.tools.tls.conftest import handshake, legacy_server_flight, record

DER = b"0\x82fake-certificate-bytes"


@pytest.mark.parametrize(("version", "wire"), [("TLSv1.0", b"\x03\x01"), ("TLSv1.1", b"\x03\x02")])
def test_client_hello_layout(version: str, wire: bytes) -> None:
    hello = client_hello(version, "example.com")
    kind, record_version, length = struct.unpack(">BHH", hello[:5])
    assert (kind, record_version, length) == (22, 0x0301, len(hello) - 5)
    assert hello[5] == 1 and int.from_bytes(hello[6:9], "big") == len(hello) - 9
    assert hello[9:11] == wire
    assert hello.find(b"example.com") > 0
    suites_at = 9 + 2 + 32 + 1
    assert int.from_bytes(hello[suites_at : suites_at + 2], "big") == 2 * len(SUITES)


def test_client_hello_without_server_name_for_ip_targets() -> None:
    with_name, without = client_hello("TLSv1.0", "example.com"), client_hello("TLSv1.0", None)
    # The SNI extension: type and length (4), list length (2), name type (1), name length (2), name.
    assert len(with_name) - len(without) == 4 + 2 + 1 + 2 + len("example.com")


def test_server_hello_certificate_and_done_mean_offered() -> None:
    answer = AnswerReader("TLSv1.0").feed(legacy_server_flight(DER))
    assert answer is not None and answer.offered and answer.certificate == DER


def test_answer_split_across_reads() -> None:
    reader = AnswerReader("TLSv1.0")
    data = legacy_server_flight(DER)
    answers = [reader.feed(data[i : i + 3]) for i in range(0, len(data), 3)]
    final = [a for a in answers if a is not None]
    assert len(final) == 1 and final[0].offered and final[0].certificate == DER


def test_alert_means_not_offered() -> None:
    answer = AnswerReader("TLSv1.1").feed(record(21, b"\x02\x46"))
    assert answer is not None and not answer.offered and "alert 70" in answer.detail


def test_server_hello_at_another_version_means_not_offered() -> None:
    answer = AnswerReader("TLSv1.1").feed(legacy_server_flight(DER, version=0x0301))
    assert answer is not None and not answer.offered and "0x0301" in answer.detail


def test_server_hello_then_close_still_counts() -> None:
    reader = AnswerReader("TLSv1.0")
    hello = struct.pack(">H", 0x0301) + bytes(32) + b"\x00" + struct.pack(">H", 0x002F) + b"\x00"
    assert reader.feed(record(22, handshake(2, hello))) is None
    answer = reader.finish()
    assert answer is not None and answer.offered and answer.certificate is None


def test_close_without_anything_is_unknown() -> None:
    assert AnswerReader("TLSv1.0").finish() is None


@pytest.mark.parametrize(
    "data",
    [
        b"HTTP/1.1 400 Bad Request\r\n\r\n",
        record(23, b"application data first"),
        record(22, handshake(11, b"\x00\x00\x00")),  # Certificate before any ServerHello
        record(22, handshake(2, b"\x03")),  # truncated ServerHello
        record(21, b"\x02"),  # short alert
        struct.pack(">BHH", 22, 0x0301, 40_000),  # oversized record
    ],
)
def test_garbage_is_an_error_not_an_answer(data: bytes) -> None:
    with pytest.raises(HelloError):
        AnswerReader("TLSv1.0").feed(data)


def test_read_limit() -> None:
    reader = AnswerReader("TLSv1.0")
    hello = struct.pack(">H", 0x0301) + bytes(32) + b"\x00" + struct.pack(">H", 0x002F) + b"\x00"
    assert reader.feed(record(22, handshake(2, hello))) is None
    # A Certificate message that claims 16 MB and never ends.
    assert reader.feed(record(22, b"\x0b\xff\xff\xff" + bytes(16_000))) is None
    with pytest.raises(HelloError, match="more than expected"):
        for _ in range(READ_LIMIT // 16_000 + 1):
            reader.feed(record(22, bytes(16_000)))


def test_malformed_certificate_gives_no_leaf() -> None:
    hello = struct.pack(">H", 0x0301) + bytes(32) + b"\x00" + struct.pack(">H", 0x002F) + b"\x00"
    answer = AnswerReader("TLSv1.0").feed(record(22, handshake(2, hello) + handshake(11, b"\x00\x00\x09\x00\x00\x01x")))
    assert answer is not None and answer.offered and answer.certificate is None
