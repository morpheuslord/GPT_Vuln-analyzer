"""ObjectReader: magic-byte decompression, byte budgets and the decompression-bomb cap."""

from __future__ import annotations

import bz2
import gzip
import lzma
import time
import zlib
from collections.abc import Iterator

import pytest
from ingest_fakes import MemorySource
from pydantic import ValidationError

from gva.ingest.guard import ReadOnlyViolation
from gva.ingest.reader import ByteBudget, ObjectReader, ReadLimits

MIB = 1024 * 1024


def reader(**limits: object) -> ObjectReader:
    return ObjectReader(ByteBudget(ReadLimits(**limits)))


async def read_one(data: bytes | object, key: str = "obj", **limits: object):  # type: ignore[no-untyped-def]
    source = MemorySource({key: data})  # type: ignore[dict-item]
    return await reader(**limits).read(source, source.ref(key))


async def test_plain_text_passthrough() -> None:
    result = await read_one(b"line one\nline two\n")
    assert result.compression == "none"
    assert result.text == "line one\nline two\n"
    assert not result.truncated and result.error is None
    assert result.bytes_read == result.decompressed == 18


async def test_gzip_by_magic_not_extension() -> None:
    by_magic = await read_one(gzip.compress(b"hello\n"), key="notes.txt")
    assert by_magic.compression == "gzip" and by_magic.text == "hello\n"
    by_name = await read_one(b"plain\n", key="fake.json.gz")
    assert by_name.compression == "none" and by_name.text == "plain\n"


async def test_multi_member_gzip() -> None:
    result = await read_one(gzip.compress(b"a\n") + gzip.compress(b"b\n"))
    assert result.text == "a\nb\n"


async def test_gzip_trailing_zero_padding_ignored() -> None:
    result = await read_one(gzip.compress(b"a\n") + b"\x00" * 512)
    assert result.text == "a\n" and result.error is None


async def test_bzip2_and_xz() -> None:
    assert (await read_one(bz2.compress(b"bz\n"))).text == "bz\n"
    assert (await read_one(lzma.compress(b"xz\n"))).compression == "xz"
    assert (await read_one(bz2.compress(b"1\n") + bz2.compress(b"2\n"))).text == "1\n2\n"


@pytest.mark.parametrize(
    ("data", "kind"),
    [(b"\x28\xb5\x2f\xfd" + b"\x00" * 20, "zstd"), (b"PK\x03\x04" + b"\x00" * 20, "zip")],
)
async def test_zstd_and_zip_reported_unsupported(data: bytes, kind: str) -> None:
    result = await read_one(data)
    assert result.compression == kind
    assert result.text is None
    assert "not supported" in (result.error or "")


def zero_bomb(total: int) -> Iterator[bytes]:
    """A gzip stream of ``total`` zero bytes, produced lazily so the test never holds it."""
    compressor = zlib.compressobj(9, zlib.DEFLATED, 31)
    block = b"\x00" * MIB
    for _ in range(total // MIB):
        piece = compressor.compress(block)
        if piece:
            yield piece
    yield compressor.flush()


async def test_decompression_bomb_capped() -> None:
    started = time.monotonic()
    result = await read_one(lambda: zero_bomb(10 * 1024 * MIB), max_object_decompressed=MIB)
    assert result.decompressed <= MIB
    assert result.bomb_suspected and result.truncated
    assert time.monotonic() - started < 5


async def test_ratio_bomb_flagged_without_hitting_cap() -> None:
    data = gzip.compress(b"\x00" * (20 * MIB))
    result = await read_one(data, max_object_decompressed=64 * MIB, max_ratio=200)
    assert result.decompressed == 20 * MIB
    assert result.bomb_suspected and not result.truncated


async def test_normal_compression_not_flagged() -> None:
    text = b"".join(f"2026-12-16 line {i} user{i % 97} GET /index.html 200\n".encode() for i in range(200_000))
    result = await read_one(gzip.compress(text))
    assert not result.bomb_suspected


async def test_corrupt_gzip_error_not_crash() -> None:
    result = await read_one(b"\x1f\x8b\x08\x00" + b"garbage!" * 50)
    assert result.compression == "gzip"
    assert result.error and "corrupt" in result.error
    assert result.truncated


async def test_truncated_gzip_keeps_complete_lines() -> None:
    data = gzip.compress(b"".join(b"record %d\n" % i for i in range(5000)))
    result = await read_one(data[: len(data) // 2])
    assert result.truncated
    assert result.text and result.text.endswith("\n")
    assert all(line.startswith("record ") for line in result.text.splitlines())


async def test_utf16_bom_decoded() -> None:
    result = await read_one("﻿{\"EventID\": 4624}\n".encode("utf-16-le"))
    assert result.encoding == "utf-16"
    assert result.text == '{"EventID": 4624}\n'


async def test_utf8_bom_stripped() -> None:
    assert (await read_one(b"\xef\xbb\xbfabc\n")).text == "abc\n"


async def test_invalid_utf8_replaced() -> None:
    result = await read_one(b"ok \xff\xfe bad\n")
    assert result.text == "ok �� bad\n"


async def test_budget_object_limit() -> None:
    source = MemorySource({"a": b"1", "b": b"2", "c": b"3"})
    budget = ByteBudget(ReadLimits(max_objects=2))
    read = ObjectReader(budget)
    results = [await read.read(source, source.ref(k)) for k in ("a", "b", "c")]
    assert [r.skipped for r in results] == [False, False, True]
    assert "max_objects" in (budget.exhausted_reason or "")
    assert source.opened == ["a", "b"]


async def test_budget_byte_limit_across_objects() -> None:
    source = MemorySource({"a": b"x" * 600, "b": b"y" * 600}, chunk=100)
    budget = ByteBudget(ReadLimits(max_bytes=1000))
    read = ObjectReader(budget)
    first = await read.read(source, source.ref("a"))
    second = await read.read(source, source.ref("b"))
    assert not first.truncated
    assert second.truncated and second.bytes_read <= 400
    assert "max_bytes" in (budget.exhausted_reason or "")


async def test_object_byte_limit() -> None:
    result = await read_one(b"z\n" * 10_000, max_object_bytes=1000)
    assert result.truncated and result.bytes_read <= 1000 + 65536


async def test_total_decompressed_budget() -> None:
    source = MemorySource({"a": gzip.compress(b"a\n" * 1000), "b": gzip.compress(b"b\n" * 1000)})
    budget = ByteBudget(ReadLimits(max_total_decompressed=2500))
    read = ObjectReader(budget)
    await read.read(source, source.ref("a"))
    second = await read.read(source, source.ref("b"))
    assert second.truncated and second.decompressed <= 500


@pytest.mark.parametrize("data", [b"", b"x"])
async def test_one_byte_and_empty_objects(data: bytes) -> None:
    result = await read_one(data)
    assert result.text == data.decode()
    assert result.error is None


async def test_stream_error_mid_object() -> None:
    def broken() -> Iterator[bytes]:
        yield b"first line\nsecond"
        raise OSError("connection reset")

    result = await read_one(broken)
    assert result.truncated
    assert "connection reset" in (result.error or "")
    assert result.text == "first line\n"


async def test_read_only_violation_is_not_swallowed() -> None:
    def refused() -> Iterator[bytes]:
        raise ReadOnlyViolation("refused s3:PutObject")
        yield b""

    with pytest.raises(ReadOnlyViolation):
        await read_one(refused)


async def test_evtx_kept_binary() -> None:
    data = b"ElfFile\x00" + b"\x01" * 100
    result = await read_one(data)
    assert result.compression == "evtx"
    assert result.binary == data and result.text is None


async def test_tiny_chunks_still_detect_magic() -> None:
    source = MemorySource({"a": gzip.compress(b"tiny\n")}, chunk=1)
    result = await reader().read(source, source.ref("a"))
    assert result.compression == "gzip" and result.text == "tiny\n"


@pytest.mark.parametrize(("text", "value"), [("1KiB", 1024), ("2MB", 2_000_000), ("3 GiB", 3 * 1024**3), (42, 42)])
def test_human_sizes(text: object, value: int) -> None:
    assert ReadLimits(max_bytes=text).max_bytes == value  # type: ignore[arg-type]


@pytest.mark.parametrize("text", ["0", "-1MB", "lots", "1.5GB", "", 0, -5])
def test_bad_sizes_rejected(text: object) -> None:
    with pytest.raises(ValidationError):
        ReadLimits(max_bytes=text)  # type: ignore[arg-type]
