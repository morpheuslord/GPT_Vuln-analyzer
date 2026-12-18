"""Record parsers: one good and one bad input per kind, plus the hostile and absurd cases."""

from __future__ import annotations

import json
import re
import sys
import types
from typing import Any

import pytest

from gva.errors import ToolUnavailable
from gva.ingest.parsers import ParsedRecord, ParserSpec, RecordParser


def parse(
    kind: str, data: str | bytes, pattern: str | None = None, **spec: Any
) -> tuple[list[ParsedRecord], RecordParser]:
    parser_spec = ParserSpec(kind=kind, pattern=pattern, **spec)  # type: ignore[arg-type]
    compiled = re.compile(pattern) if pattern else None
    parser = RecordParser.for_spec(parser_spec, compiled)
    return list(parser.parse(data)), parser


# -- json_records ---------------------------------------------------------------------------


def test_json_records_good_and_bad() -> None:
    records, parser = parse("json_records", '{"Records": [{"a": 1}, {"a": 2}]}', records_path="Records")
    assert [r.fields for r in records] == [{"a": 1}, {"a": 2}]
    assert [r.index for r in records] == [0, 1]
    assert parser.errors == 0
    records, parser = parse("json_records", '{"Other": []}', records_path="Records")
    assert records == [] and parser.errors == 1


def test_json_records_bare_list() -> None:
    records, parser = parse("json_records", '[{"a": 1}, 7, {"b": 2}]', records_path="Records")
    assert [r.fields for r in records] == [{"a": 1}, {"b": 2}]
    assert parser.errors == 1  # the 7 is not a record


def test_json_records_back_to_back_documents() -> None:
    text = '{"Records": [{"a": 1}]}{"Records": [{"a": 2}]}\n{"Records": [{"a": 3}]}'
    records, _ = parse("json_records", text, records_path="Records")
    assert [r.fields["a"] for r in records] == [1, 2, 3]


def test_json_records_truncated_document_keeps_complete_records() -> None:
    full = json.dumps({"Records": [{"n": i, "pad": "x" * 50} for i in range(10)]})
    cut = full[: len(full) // 2]
    records, parser = parse("json_records", cut, records_path="Records")
    assert 1 <= len(records) < 10
    assert [r.fields["n"] for r in records] == list(range(len(records)))
    assert parser.errors >= 1


def test_json_records_bare_records_reads_json_lines() -> None:
    text = '{"time": "t1", "operationName": "x"}\nnot json\n{"time": "t2", "operationName": "y"}\n'
    records, parser = parse("json_records", text, records_path="records", bare_records=True)
    assert [r.fields["time"] for r in records] == ["t1", "t2"]
    assert parser.errors == 1


def test_json_depth_bomb_counted() -> None:
    bomb = "[" * 10_000 + "]" * 10_000
    records, parser = parse("json_records", bomb, records_path="Records")
    assert records == [] and parser.errors >= 1
    lines, parser = parse("json_lines", '{"a":' * 100 + "1" + "}" * 100 + "\n" + '{"ok": 1}\n')
    assert [r.fields for r in lines] == [{"ok": 1}]
    assert parser.errors == 1


# -- json_lines -----------------------------------------------------------------------------


def test_jsonl_garbage_lines_counted() -> None:
    text = '{"a": 1}\n\nnot json\n[1, 2]\n"string"\n{"a": 2}\r\n'
    records, parser = parse("json_lines", text)
    assert [r.fields for r in records] == [{"a": 1}, {"a": 2}]
    assert parser.errors == 3
    assert len(parser.error_notes) == 3


def test_json_line_separators_inside_strings_are_not_line_breaks() -> None:
    record = {"msg": "a\u2028b\x0cc"}
    records, parser = parse("json_lines", json.dumps(record, ensure_ascii=False) + "\n")
    assert records[0].fields == record and parser.errors == 0


def test_64k_line_cap() -> None:
    text = '{"a": "' + "x" * (70 * 1024) + '"}\n{"a": "short"}\n'
    records, parser = parse("json_lines", text)
    assert [r.fields for r in records] == [{"a": "short"}]
    assert parser.errors == 1


def test_error_notes_are_capped() -> None:
    records, parser = parse("json_lines", "bad\n" * 500)
    assert records == [] and parser.errors == 500
    assert len(parser.error_notes) == RecordParser.MAX_NOTES


# -- header_delimited ------------------------------------------------------------------------


def test_header_delimited_uses_file_header() -> None:
    text = "version srcaddr dstaddr action\n2 10.0.0.1 10.0.0.2 ACCEPT\n2 - - REJECT\n"
    records, parser = parse("header_delimited", text, delimiter=" ")
    assert records[0].fields == {"version": "2", "srcaddr": "10.0.0.1", "dstaddr": "10.0.0.2", "action": "ACCEPT"}
    assert records[1].fields["srcaddr"] is None
    assert parser.errors == 0


def test_header_delimited_custom_vpc_fields() -> None:
    text = "flow-direction pkt-srcaddr srcaddr\ningress 10.0.0.9 10.0.0.1\n"
    records, _ = parse("header_delimited", text, delimiter=" ", fields=["version", "srcaddr"])
    assert records[0].fields == {"flow-direction": "ingress", "pkt-srcaddr": "10.0.0.9", "srcaddr": "10.0.0.1"}


def test_header_delimited_column_mismatch_counted() -> None:
    records, parser = parse("header_delimited", "a b\n1 2 3\n4 5\n", delimiter=" ")
    assert [r.fields for r in records] == [{"a": "4", "b": "5"}]
    assert parser.errors == 1


def test_header_delimited_without_header_uses_spec_fields() -> None:
    records, _ = parse("header_delimited", "2 10.0.0.1\n", delimiter=" ", fields=["version", "srcaddr"])
    assert records[0].fields == {"version": "2", "srcaddr": "10.0.0.1"}
    records, parser = parse("header_delimited", "2 10.0.0.1\n", delimiter=" ")
    assert records == [] and parser.errors == 1


# -- w3c --------------------------------------------------------------------------------------


def test_w3c_fields_header_and_datetime() -> None:
    text = "#Version: 1.0\n#Fields: date time c-ip\n2026-12-16\t08:01:02\t192.0.2.1\n"
    records, parser = parse("w3c", text, delimiter="\t")
    assert records[0].fields["_datetime"] == "2026-12-16 08:01:02"
    assert records[0].fields["c-ip"] == "192.0.2.1"
    assert parser.errors == 0


def test_w3c_data_before_fields_counted() -> None:
    records, parser = parse("w3c", "2026-12-16\t08:01:02\n#Fields: date time\nbad\n", delimiter="\t")
    assert records == [] and parser.errors == 2


# -- zeek -------------------------------------------------------------------------------------


def test_zeek_unset_and_empty() -> None:
    text = (
        "#separator \\x09\n#path\tconn\n#fields\tts\tuid\tservice\torig_bytes\n"
        "1765872000.1\tC1\t-\t(empty)\n1765872001.2\tC2\tdns\t10\n"
    )
    records, parser = parse("zeek_tsv", text)
    assert records[0].fields == {
        "ts": "1765872000.1",
        "uid": "C1",
        "service": None,
        "orig_bytes": None,
        "_path": "conn",
    }
    assert records[1].fields["service"] == "dns"
    assert parser.errors == 0


def test_zeek_rows_before_fields_counted() -> None:
    records, parser = parse("zeek_tsv", "1\t2\n#fields\ta\tb\n1\t2\t3\n")
    assert records == [] and parser.errors == 2


# -- quoted_delimited -------------------------------------------------------------------------


def test_quoted_delimited_alb_line() -> None:
    line = 'https 2026-12-16T08:01:02Z app/lb 192.0.2.10:465 - "GET / HTTP/1.1" "curl \\"x\\"" [16/Dec/2026]'
    names = ["type", "time", "elb", "client:port", "target:port", "request", "user_agent", "when"]
    records, parser = parse("quoted_delimited", line, fields=names)
    fields = records[0].fields
    assert fields["request"] == "GET / HTTP/1.1"
    assert fields["target:port"] is None
    assert fields["when"] == "16/Dec/2026"
    assert parser.errors == 0


def test_quoted_delimited_short_line_counted_and_extra_kept() -> None:
    records, parser = parse("quoted_delimited", "a\nx y z w v\n", fields=["p", "q", "r", "s"])
    assert len(records) == 1 and records[0].fields["_extra"] == ["v"]
    assert parser.errors == 1


# -- regex ------------------------------------------------------------------------------------


def test_regex_no_match_counted() -> None:
    records, parser = parse("regex", "alice 1\n!! no\nbob -\n", pattern=r"^(?P<user>\w+) (?P<n>\S+)$")
    assert [r.fields for r in records] == [{"user": "alice", "n": "1"}, {"user": "bob", "n": None}]
    assert parser.errors == 1


def test_regex_parser_needs_a_compiled_pattern() -> None:
    with pytest.raises(ValueError, match="compiled pattern"):
        RecordParser.for_spec(ParserSpec(kind="regex", pattern="^x$"))


# -- azure flow tuples ------------------------------------------------------------------------


def test_azure_flow_tuples_exploded_nsg_and_vnet() -> None:
    nsg = {
        "records": [
            {
                "time": "2026-12-16T08:00:00Z",
                "resourceId": "/NSG1",
                "properties": {
                    "Version": 2,
                    "flows": [
                        {"rule": "R1", "flows": [{"mac": "M", "flowTuples": ["1,1.1.1.1,2.2.2.2,1,22,T,I,D,B,,,,"]}]}
                    ],
                },
            }
        ]
    }
    vnet = {
        "records": [
            {
                "time": "2026-12-16T08:00:00Z",
                "flowRecords": {
                    "flows": [
                        {
                            "aclID": "acl",
                            "flowGroups": [
                                {"rule": "R2", "flowTuples": ["1000,3.3.3.3,4.4.4.4,5,443,6,O,B,NX,1,2,3,4"]}
                            ],
                        }
                    ]
                },
            }
        ]
    }
    records, parser = parse("azure_flow_tuples", json.dumps(nsg))
    assert records[0].fields["flow_kind"] == "nsg"
    assert records[0].fields["decision"] == "D" and records[0].fields["rule"] == "R1"
    assert records[0].fields["resourceId"] == "/NSG1"
    records, parser = parse("azure_flow_tuples", json.dumps(vnet))
    assert records[0].fields["flow_kind"] == "vnet"
    assert records[0].fields["acl_id"] == "acl" and records[0].fields["bytes_src_to_dst"] == "2"
    assert parser.errors == 0


def test_azure_flow_bad_shapes_counted() -> None:
    bad = {"records": [{"properties": {"flows": "nope"}}, {"neither": 1}, 5, {"flowRecords": {"flows": [{"x": 1}]}}]}
    records, parser = parse("azure_flow_tuples", json.dumps(bad))
    assert records == [] and parser.errors == 4
    records, parser = parse(
        "azure_flow_tuples", '{"records": [{"properties": {"flows": [{"flows": [{"flowTuples": ["1,2"]}]}]}}]}'
    )
    assert records == [] and parser.errors == 1


# -- evtx -------------------------------------------------------------------------------------


def test_evtx_missing_module_tool_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "Evtx", None)
    monkeypatch.setitem(sys.modules, "Evtx.Evtx", None)
    parser = RecordParser.for_spec(ParserSpec(kind="evtx"))
    with pytest.raises(ToolUnavailable, match="python-evtx"):
        list(parser.parse(b"ElfFile\x00"))


EVENT_XML = (
    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
    "<EventID>4625</EventID><Channel>Security</Channel><Computer>dc01</Computer>"
    '<TimeCreated SystemTime="2026-12-16T08:00:00.000Z"/></System>'
    '<EventData><Data Name="TargetUserName">admin</Data><Data>anon</Data></EventData></Event>'
)


class _FakeRecord:
    def __init__(self, xml: str) -> None:
        self._xml = xml

    def xml(self) -> str:
        return self._xml


class _FakeChunk:
    def __init__(self, xmls: list[str]) -> None:
        self.xmls = xmls

    def records(self) -> list[_FakeRecord]:
        return [_FakeRecord(x) for x in self.xmls]


def _fake_evtx(xmls: list[str]) -> types.ModuleType:
    module = types.ModuleType("Evtx.Evtx")

    class FileHeader:
        def __init__(self, data: bytes, offset: int) -> None:
            if not data.startswith(b"ElfFile"):
                raise ValueError("bad magic")

        def chunks(self) -> list[_FakeChunk]:
            return [_FakeChunk(xmls)]

    module.FileHeader = FileHeader  # type: ignore[attr-defined]
    return module


def test_evtx_with_fake_module(monkeypatch: pytest.MonkeyPatch) -> None:
    billion_laughs = '<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><Event>&b;</Event>'
    monkeypatch.setitem(sys.modules, "Evtx", types.ModuleType("Evtx"))
    monkeypatch.setitem(sys.modules, "Evtx.Evtx", _fake_evtx([EVENT_XML, "<broken", billion_laughs]))
    parser = RecordParser.for_spec(ParserSpec(kind="evtx"))
    records = list(parser.parse(b"ElfFile\x00rest"))
    assert len(records) == 1
    fields = records[0].fields
    assert fields["EventID"] == "4625" and fields["Channel"] == "Security"
    assert fields["TimeCreated"] == "2026-12-16T08:00:00.000Z"
    assert fields["EventData"] == {"TargetUserName": "admin", "Data1": "anon"}
    assert parser.errors == 2  # the broken record and the one with a DTD
    corrupt = RecordParser.for_spec(ParserSpec(kind="evtx"))
    assert list(corrupt.parse(b"garbage")) == [] and corrupt.errors == 1
    text = RecordParser.for_spec(ParserSpec(kind="evtx"))
    assert list(text.parse("ElfFile as text")) == [] and text.errors == 1


# -- spec checks ------------------------------------------------------------------------------


def test_parser_spec_rejects_absurd_values() -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        ParserSpec(kind="csv")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        ParserSpec(kind="header_delimited", delimiter=";;")
    with pytest.raises(ValidationError):
        ParserSpec(kind="regex", pattern="x" * 2001)
    with pytest.raises(ValidationError):
        ParserSpec(kind="json_lines", unknown=1)  # type: ignore[call-arg]


def test_bytes_input_with_invalid_utf8_is_decoded_with_replacement() -> None:
    records, parser = parse("json_lines", b'{"a": "\xff"}\n')
    assert records[0].fields == {"a": "\ufffd"} and parser.errors == 0
