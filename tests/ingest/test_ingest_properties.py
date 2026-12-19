"""Property tests for log format detection and record parsing.

Detection and every parser must return records or a Detection with an error count, never crash
on arbitrary input. ``ToolUnavailable`` (an optional library is missing) is the one documented
refusal. The hostile cases mirror ``fuzz/fuzz_log_formats.py`` and ``fuzz/fuzz_log_parsers.py``.
"""

from __future__ import annotations

import re
from typing import get_args

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from gva.errors import ToolUnavailable
from gva.ingest.fingerprints import FormatRegistry, Sample
from gva.ingest.parsers import ParsedRecord, ParserKind, ParserSpec, RecordParser

PROPS = settings(max_examples=200, deadline=None)
REGISTRY = FormatRegistry.default()
KINDS = list(get_args(ParserKind))
REGEX_PATTERN = r"(?P<src>\S+) (?P<status>\d+)"
HOSTILE_BYTES = [
    b"",
    b"\x00" * 64,
    b"\xff\xfe\x80 not utf-8",
    b"[" * 100_000,
    b"{" * 100_000,
    b"x" * 1_000_000,
    b"'; DROP TABLE events; --\n",
]


def spec_for(kind: str) -> ParserSpec:
    """A spec that is valid for ``kind``; the fields a kind does not read are harmless."""
    return ParserSpec(
        kind=kind,  # type: ignore[arg-type]
        records_path="Records" if kind == "json_records" else None,
        delimiter="," if kind != "regex" else None,
        pattern=REGEX_PATTERN if kind == "regex" else None,
    )


def run_parser(kind: str, data: bytes) -> tuple[list[ParsedRecord], RecordParser]:
    spec = spec_for(kind)
    compiled = re.compile(REGEX_PATTERN) if kind == "regex" else None
    parser = RecordParser.for_spec(spec, compiled)
    return list(parser.parse(data)), parser


def assert_parser_shape(records: list[ParsedRecord], parser: RecordParser) -> None:
    assert [record.index for record in records] == sorted({record.index for record in records})
    assert all(isinstance(record.fields, dict) for record in records)
    assert parser.errors >= 0
    assert len(parser.error_notes) <= RecordParser.MAX_NOTES


# -- format detection -----------------------------------------------------------------------


@PROPS
@given(head=st.text(max_size=8000), key=st.text(max_size=120), magic=st.binary(max_size=16))
def test_detection_gives_a_bounded_confidence(head: str, key: str, magic: bytes) -> None:
    detection = REGISTRY.detect(Sample(key=key, head=head, binary_magic=magic))
    assert 0.0 <= detection.confidence <= 1.0
    assert detection.spec is None or detection.spec.name in REGISTRY.names()


@pytest.mark.parametrize(
    ("head", "only"),
    [
        ("", None),
        ("   \n\t", None),
        ("x" * 200_000, None),
        ("a,b\n1,2\n", ["no-such-format"]),
        ("\x00\x00\x00", None),
    ],
    ids=["empty", "whitespace", "one-huge-line", "forced-unknown-format", "nul"],
)
def test_detection_refuses_unknown_or_empty_heads(head: str, only: list[str] | None) -> None:
    detection = REGISTRY.detect(Sample(key="hostile", head=head), only=only)
    assert detection.confidence >= 0.0
    if only is not None or not head.strip():
        assert detection.spec is None


# -- record parsers -------------------------------------------------------------------------


@pytest.mark.parametrize("kind", KINDS)
@PROPS
@given(data=st.binary(max_size=4000))
def test_parsers_return_ordered_records_for_any_bytes(kind: str, data: bytes) -> None:
    try:
        records, parser = run_parser(kind, data)
    except ToolUnavailable:
        return
    assert_parser_shape(records, parser)


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize(
    "data", HOSTILE_BYTES, ids=["empty", "nul", "bad-utf8", "deep-bracket", "deep-brace", "one-mb-line", "sql"]
)
def test_parsers_survive_hostile_bytes(kind: str, data: bytes) -> None:
    try:
        records, parser = run_parser(kind, data)
    except ToolUnavailable:
        return
    assert_parser_shape(records, parser)


def test_json_records_reads_a_good_document() -> None:
    records, parser = run_parser("json_records", b'{"Records": [{"a": 1}, {"a": 2}]}')
    assert [record.fields for record in records] == [{"a": 1}, {"a": 2}]
    assert parser.errors == 0


def test_header_delimited_reads_a_good_table() -> None:
    records, parser = run_parser("header_delimited", b"a,b\n1,2\n3,4\n")
    assert len(records) == 2 and parser.errors == 0


def test_json_records_refuses_a_document_without_records() -> None:
    records, parser = run_parser("json_records", b'{"Other": []}')
    assert records == []
    assert parser.errors >= 1


@PROPS
@given(depth=st.integers(min_value=1, max_value=5000))
def test_json_records_survives_any_nesting_depth(depth: int) -> None:
    data = ("[" * depth + "]" * depth).encode()
    records, parser = run_parser("json_records", data)
    assert_parser_shape(records, parser)


def test_parser_spec_refuses_a_two_character_delimiter() -> None:
    with pytest.raises(ValueError):
        ParserSpec(kind="header_delimited", delimiter=",,")  # type: ignore[arg-type]


def test_parser_spec_refuses_an_unknown_kind() -> None:
    with pytest.raises(ValueError):
        ParserSpec(kind="not-a-kind", delimiter=",")  # type: ignore[arg-type]
