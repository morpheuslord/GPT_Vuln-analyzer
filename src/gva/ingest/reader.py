"""Turn an object's byte stream into bounded text, whatever compression it uses.

Compression is detected from magic bytes, never from the file name. Every read draws from one
``ByteBudget`` per run, and decompressed output is capped per object and per run, so a
decompression bomb (a few KB that inflate to terabytes) stops at the cap and is flagged.
"""

from __future__ import annotations

import bz2
import lzma
import re
import zlib
from collections.abc import Callable
from contextlib import aclosing
from typing import Any, Literal, Protocol

from pydantic import BaseModel, Field, field_validator

from gva.errors import ScopeViolation
from gva.ingest.sources import LogSource, ObjectRef

Compression = Literal["none", "gzip", "bzip2", "xz", "zstd", "zip", "evtx", "parquet"]

_MAGIC: tuple[tuple[bytes, Compression], ...] = (
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"PK\x03\x04", "zip"),
    (b"ElfFile\x00", "evtx"),
    (b"PAR1", "parquet"),
)
_MAGIC_LEN = max(len(magic) for magic, _ in _MAGIC)
_SIZE = re.compile(r"^\s*(\d+)\s*(B|KB|MB|GB|TB|KIB|MIB|GIB|TIB)?\s*$", re.IGNORECASE)
_UNITS = {
    "B": 1,
    "KB": 10**3,
    "MB": 10**6,
    "GB": 10**9,
    "TB": 10**12,
    "KIB": 2**10,
    "MIB": 2**20,
    "GIB": 2**30,
    "TIB": 2**40,
}
# Ratios are only judged on outputs this large; small files compress oddly well.
_RATIO_FLOOR = 10 * 2**20


class ReadLimits(BaseModel):
    """Byte limits for one run. Sizes accept integers or strings such as ``"512MiB"`` or ``"2GB"``."""

    max_objects: int = Field(default=10_000, ge=1)
    max_bytes: int = Field(default=2 * 2**30, ge=1)
    max_object_bytes: int = Field(default=512 * 2**20, ge=1)
    max_object_decompressed: int = Field(default=256 * 2**20, ge=1)
    max_total_decompressed: int = Field(default=8 * 2**30, ge=1)
    max_ratio: int = Field(default=200, ge=2)

    @field_validator(
        "max_bytes", "max_object_bytes", "max_object_decompressed", "max_total_decompressed", mode="before"
    )
    @classmethod
    def _human_size(cls, value: Any) -> Any:
        if isinstance(value, str):
            match = _SIZE.match(value)
            if match is None:
                raise ValueError(f"cannot read size {value!r}: use a number of bytes or e.g. 512MiB")
            return int(match[1]) * _UNITS[(match[2] or "B").upper()]
        return value


class ByteBudget:
    """Counts objects and bytes across one run and says when a limit is reached."""

    def __init__(self, limits: ReadLimits) -> None:
        self.limits = limits
        self.objects = 0
        self.bytes = 0
        self.decompressed = 0
        self.exhausted_reason: str | None = None

    def take_object(self) -> bool:
        if self.objects >= self.limits.max_objects:
            self.exhausted_reason = f"reached max_objects={self.limits.max_objects}"
            return False
        self.objects += 1
        return True

    def grant_bytes(self, wanted: int) -> int:
        """Grant up to ``wanted`` compressed bytes; fewer means the run's byte budget ran out."""
        granted = max(0, min(wanted, self.limits.max_bytes - self.bytes))
        self.bytes += granted
        if granted < wanted:
            self.exhausted_reason = f"reached max_bytes={self.limits.max_bytes}"
        return granted

    def remaining_decompressed(self) -> int:
        return max(0, self.limits.max_total_decompressed - self.decompressed)

    def take_decompressed(self, amount: int) -> None:
        self.decompressed += amount
        if self.remaining_decompressed() == 0:
            self.exhausted_reason = f"reached max_total_decompressed={self.limits.max_total_decompressed}"


class DecodedObject(BaseModel):
    """What reading one object produced. ``text`` is None for binary formats and unsupported containers."""

    ref: ObjectRef
    compression: Compression = "none"
    text: str | None = None
    binary: bytes | None = None
    bytes_read: int = 0
    decompressed: int = 0
    truncated: bool = False
    bomb_suspected: bool = False
    skipped: bool = False
    encoding: str = "utf-8"
    error: str | None = None


class _Decompressor(Protocol):
    # Read-only on purpose: bz2 and lzma expose these as properties, not plain attributes.
    @property
    def eof(self) -> bool: ...
    @property
    def unused_data(self) -> bytes: ...
    @property
    def needs_input(self) -> bool: ...

    def decompress(self, data: bytes, max_length: int = -1) -> bytes: ...


class _GzipMember:
    """Gives zlib's gzip decoder the same shape as the bz2 and lzma decompressors."""

    def __init__(self) -> None:
        self._inner = zlib.decompressobj(31)
        self._tail = b""
        self._full = False

    @property
    def eof(self) -> bool:
        return self._inner.eof

    @property
    def unused_data(self) -> bytes:
        return self._inner.unused_data

    @property
    def needs_input(self) -> bool:
        return not self._tail and not self._full

    def decompress(self, data: bytes, max_length: int = -1) -> bytes:
        out = self._inner.decompress(self._tail + data, max_length)
        self._tail = self._inner.unconsumed_tail
        self._full = max_length > 0 and len(out) == max_length
        return out


_FACTORIES: dict[str, tuple[bytes, Callable[[], _Decompressor]]] = {
    "gzip": (b"\x1f\x8b", _GzipMember),
    "bzip2": (b"BZh", bz2.BZ2Decompressor),
    "xz": (b"\xfd7zXZ\x00", lzma.LZMADecompressor),
}


class _Inflater:
    """Streams one compressed object, member after member, never past ``room`` bytes of output."""

    def __init__(self, kind: str) -> None:
        self.magic, self.factory = _FACTORIES[kind]
        self.current = self.factory()
        self.more = False  # output was cut at the cap while data was still waiting
        self.done = False  # trailing non-member bytes (padding) were dropped

    def feed(self, data: bytes, room: int) -> bytes:
        out = bytearray()
        while not self.done:
            if self.current.eof:
                data = self.current.unused_data + data
                if not data:
                    break
                if not data.startswith(self.magic):
                    self.done = True  # trailing padding after the last member
                    break
                self.current = self.factory()
            if len(out) >= room:
                self.more = bool(data) or not self.current.needs_input
                break
            if self.current.needs_input and not data:
                break
            piece = self.current.decompress(data, room - len(out))
            data = b""
            out += piece
            if not piece and self.current.needs_input and not self.current.eof:
                break
        return bytes(out)


class ObjectReader:
    """Reads one object at a time under a shared ``ByteBudget``."""

    def __init__(self, budget: ByteBudget) -> None:
        self.budget = budget

    async def read(self, source: LogSource, ref: ObjectRef) -> DecodedObject:
        """Read, decompress and decode ``ref``. Problems are reported in the result, not raised.

        A ``ScopeViolation`` (a refused cloud call) is the one exception that propagates.
        """
        if not self.budget.take_object():
            return DecodedObject(ref=ref, skipped=True, error=self.budget.exhausted_reason)
        result = DecodedObject(ref=ref)
        head = b""  # bytes held back until there are enough to recognise the magic
        started = False
        inflater: _Inflater | None = None
        output = bytearray()
        try:
            async with aclosing(source.open(ref)) as stream:
                async for raw_chunk in stream:
                    chunk = self._take_input(result, raw_chunk)
                    if not started:
                        head += chunk
                        if len(head) < _MAGIC_LEN and not result.truncated:
                            continue
                        started, chunk = True, head
                        inflater = self._start(result, head)
                        if result.error:
                            break
                    if not self._consume(result, inflater, chunk, output):
                        break
            if not started and not result.error:  # the whole object was shorter than the longest magic
                inflater = self._start(result, head)
                if not result.error:
                    self._consume(result, inflater, head, output)
        except ScopeViolation:
            raise
        except (zlib.error, OSError, EOFError, lzma.LZMAError) as exc:
            result.truncated = True
            result.error = self._describe_error(result, exc)
        except source.READ_ERRORS as exc:  # SDK errors mid-stream: keep what was read, report the rest
            result.truncated = True
            result.error = f"read failed: {type(exc).__name__}: {str(exc)[:200]}"
        if inflater is not None and inflater.more:
            result.truncated = True
        elif inflater is not None and not inflater.current.eof and not inflater.done and not result.truncated:
            result.truncated = True
            result.error = f"{result.compression} data ends early: the object looks cut off"
        self._judge_bomb(result)
        self._decode(result, output)
        return result

    def _take_input(self, result: DecodedObject, chunk: bytes) -> bytes:
        allowed = min(len(chunk), self.budget.limits.max_object_bytes - result.bytes_read)
        granted = self.budget.grant_bytes(max(0, allowed))
        if granted < len(chunk):
            result.truncated = True
        result.bytes_read += granted
        return chunk[:granted]

    @staticmethod
    def _start(result: DecodedObject, head: bytes) -> _Inflater | None:
        for magic, kind in _MAGIC:
            if head.startswith(magic):
                result.compression = kind
                break
        if result.compression in {"zstd", "zip"}:
            result.error = f"{result.compression} containers are not supported; decompress them first"
            return None
        if result.compression in _FACTORIES:
            return _Inflater(result.compression)
        return None

    def _consume(self, result: DecodedObject, inflater: _Inflater | None, chunk: bytes, output: bytearray) -> bool:
        """Append decompressed output; False once a cap is reached."""
        room = min(self.budget.limits.max_object_decompressed - len(output), self.budget.remaining_decompressed())
        if inflater is None:
            piece = chunk[:room]
            if len(piece) < len(chunk):
                result.truncated = True
        else:
            piece = inflater.feed(chunk, room)
        output += piece
        result.decompressed += len(piece)
        self.budget.take_decompressed(len(piece))
        if inflater is not None and inflater.more:
            result.truncated = True
            return False
        return not result.truncated

    def _judge_bomb(self, result: DecodedObject) -> None:
        if result.compression not in _FACTORIES:
            return
        capped = result.truncated and result.decompressed >= self.budget.limits.max_object_decompressed
        ratio = result.decompressed / max(result.bytes_read, 1)
        if capped or (result.decompressed > _RATIO_FLOOR and ratio > self.budget.limits.max_ratio):
            result.bomb_suspected = True

    @staticmethod
    def _describe_error(result: DecodedObject, exc: BaseException) -> str:
        if isinstance(exc, (zlib.error, lzma.LZMAError, EOFError)) or (
            isinstance(exc, OSError) and result.compression in _FACTORIES and "Invalid data" in str(exc)
        ):
            return f"corrupt {result.compression} data: {str(exc)[:200]}"
        return f"read failed: {type(exc).__name__}: {str(exc)[:200]}"

    def _decode(self, result: DecodedObject, output: bytearray) -> None:
        data = bytes(output)
        if result.compression == "parquet":
            self._decode_parquet(result, data)
            return
        if result.compression == "evtx":
            result.binary = data
            return
        if result.compression in {"zstd", "zip"}:
            return
        if data.startswith(b"\xef\xbb\xbf"):
            text = data[3:].decode("utf-8", errors="replace")
        elif data.startswith((b"\xff\xfe", b"\xfe\xff")):
            result.encoding = "utf-16"
            text = data[: len(data) - len(data) % 2].decode("utf-16", errors="replace")
        else:
            text = data.decode("utf-8", errors="replace")
        if (result.truncated or result.error) and "\n" in text and not text.endswith("\n"):
            text = text[: text.rfind("\n") + 1]
        result.text = text

    def _decode_parquet(self, result: DecodedObject, data: bytes) -> None:
        """Turn a Parquet object into text the parsers know (VPC Flow columns, else JSON lines).

        Parquet keeps its index at the end, so an object cut short by a size limit cannot be
        read at all. Text output is capped at the per-object decompressed limit.
        """
        if result.truncated:
            result.error = "parquet object is larger than the per-object limit; raise max_object_bytes to read it"
            result.text = ""
            return
        limit = self.budget.limits.max_object_decompressed
        try:
            text, cut = parquet_text(data, limit)
        except ImportError:
            result.error = "parquet objects need the ingest extra (duckdb)"
            result.text = ""
            return
        except (OSError, ValueError) as exc:  # a hostile or broken file (duckdb errors arrive as ValueError)
            result.error = f"unreadable parquet data: {type(exc).__name__}"
            result.text = ""
            return
        result.truncated = cut
        result.decompressed = len(text.encode())
        result.text = text


def parquet_text(data: bytes, limit: int) -> tuple[str, bool]:
    """Parquet rows as text of at most ``limit`` bytes, and whether rows were left out.

    VPC Flow Logs in Parquet become the space-separated text format with a header line (column
    names with ``-``, missing values as ``-``), so the built-in VPC Flow spec reads them; any
    other Parquet becomes one JSON object per row.
    """
    import json
    import os
    import tempfile

    import duckdb

    fd, name = tempfile.mkstemp(suffix=".parquet")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        with duckdb.connect(":memory:") as conn:
            cursor = conn.execute("SELECT * FROM read_parquet(?)", [name])
            columns = [str(item[0]) for item in cursor.description or []]
            # VPC Flow Logs' Parquet columns use ``_`` where the text format has ``-``.
            flow = {"srcaddr", "dstaddr"} <= set(columns) or "log_status" in columns
            lines: list[str] = []
            size = 0
            if flow:
                lines.append(" ".join(column.replace("_", "-") for column in columns))
                size = len(lines[0]) + 1
            while rows := cursor.fetchmany(1000):
                for row in rows:
                    if flow:
                        line = " ".join("-" if value is None else str(value).replace(" ", "_") for value in row)
                    else:
                        line = json.dumps(dict(zip(columns, row, strict=True)), default=str, ensure_ascii=False)
                    size += len(line.encode()) + 1
                    if size > limit:
                        return "\n".join(lines) + "\n", True
                    lines.append(line)
        return ("\n".join(lines) + "\n") if lines else "", False
    except duckdb.Error as exc:
        raise ValueError("duckdb could not read the parquet data") from exc
    finally:
        os.unlink(name)
