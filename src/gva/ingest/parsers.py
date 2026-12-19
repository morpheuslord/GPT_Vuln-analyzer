"""Turn decoded log text into records (field dictionaries), one parser per log layout.

Parsers never raise on bad input. A line or document they cannot read is counted in
``errors`` (with a short note in ``error_notes``) and parsing goes on, so one corrupt line
never costs the rest of the file. Lines are capped at 64 KiB and JSON nesting at 64 levels.
"""

from __future__ import annotations

import importlib
import json
import re
import struct
from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any, ClassVar, Literal

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import ParseError
from defusedxml.ElementTree import fromstring as parse_xml
from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator

from gva.errors import ToolUnavailable

ParserKind = Literal[
    "json_records",
    "json_lines",
    "header_delimited",
    "w3c",
    "zeek_tsv",
    "quoted_delimited",
    "regex",
    "azure_flow_tuples",
    "evtx",
]


class ParserSpec(BaseModel):
    """How to split one log object into records. Part of a ``MappingSpec``."""

    model_config = ConfigDict(extra="forbid")

    kind: ParserKind
    records_path: str | None = Field(None, max_length=256, description="Dotted path to the record list")
    delimiter: str | None = Field(None, min_length=1, max_length=1, description="Column separator")
    fields: list[str] | None = Field(None, max_length=512, description="Column names when the file has none")
    pattern: str | None = Field(None, max_length=2000, description="Regex with named groups, one record a line")
    bare_records: bool = Field(
        False, description="json_records only: a document without the record list is itself one record (JSON lines)"
    )

    @field_validator("fields")
    @classmethod
    def _field_names(cls, names: list[str] | None) -> list[str] | None:
        if names is not None and any(not name or len(name) > 128 for name in names):
            raise ValueError("field names must be 1-128 characters")
        return names


@dataclass(frozen=True, slots=True)
class ParsedRecord:
    """One record: its position, its fields and the text it came from."""

    index: int
    fields: dict[str, JsonValue]
    raw: str


@dataclass
class RecordParser(ABC):
    """Base parser: shared line splitting, JSON loading and error counting."""

    spec: ParserSpec
    errors: int = 0
    error_notes: list[str] = field(default_factory=list)
    broken_at: int | None = None
    # Longest line a parser accepts; mapping lowers it for untrusted specs.
    max_line: int = 64 * 1024

    MAX_DEPTH: ClassVar[int] = 64
    MAX_NOTES: ClassVar[int] = 20
    NULLS: ClassVar[frozenset[str]] = frozenset({"-"})

    @abstractmethod
    def parse(self, data: str | bytes) -> Iterator[ParsedRecord]:
        """Yield the records in one decoded object."""

    @classmethod
    def for_spec(cls, spec: ParserSpec, pattern: re.Pattern[str] | None = None) -> RecordParser:
        """The parser for ``spec.kind``. A regex parser takes the already safety-checked pattern."""
        parser_class = _PARSERS[spec.kind]
        if parser_class is RegexParser:
            if pattern is None:
                raise ValueError("a regex parser needs a compiled pattern")
            return RegexParser(spec, compiled=pattern)
        return parser_class(spec)

    def fail(self, note: str) -> None:
        self.errors += 1
        if len(self.error_notes) < self.MAX_NOTES:
            self.error_notes.append(note[:200])

    @staticmethod
    def as_text(data: str | bytes) -> str:
        return data if isinstance(data, str) else data.decode("utf-8", errors="replace")

    def lines(self, data: str | bytes) -> Iterator[tuple[int, str]]:
        """Non-empty lines with their 1-based numbers; over-long lines are counted and skipped.

        Only ``\n`` ends a line (a trailing ``\r`` is dropped). ``str.splitlines`` would also split
        on form feeds, U+2028 and friends, which are legal inside a JSON string.
        """
        for number, line in enumerate(self.as_text(data).split("\n"), start=1):
            line = line.removesuffix("\r")
            if len(line) > self.max_line:
                self.fail(f"line {number}: longer than {self.max_line} characters")
                continue
            if line.strip():
                yield number, line

    def load_json(self, text: str, where: str) -> Any:
        """Parse JSON, or count an error and return ``None``. Nesting deeper than 64 is an error."""
        try:
            value = json.loads(text)
        except (ValueError, RecursionError):
            self.fail(f"{where}: not valid JSON")
            return None
        return value if self.depth_ok(value, text, where) else None

    def depth_ok(self, value: Any, text: str, where: str) -> bool:
        if text.count("[") + text.count("{") <= self.MAX_DEPTH:
            return True
        stack: list[tuple[Any, int]] = [(value, 1)]
        while stack:
            node, depth = stack.pop()
            if depth > self.MAX_DEPTH:
                self.fail(f"{where}: nested deeper than {self.MAX_DEPTH} levels")
                return False
            if isinstance(node, dict):
                stack.extend((child, depth + 1) for child in node.values())
            elif isinstance(node, list):
                stack.extend((child, depth + 1) for child in node)
        return True

    def documents(self, data: str | bytes) -> Iterator[Any]:
        """One or more JSON documents written back to back (Firehose writes them that way).

        When a document is broken (often because the object was cut off by a size cap), its
        start offset is left in ``broken_at`` so a subclass can salvage the records before the cut.
        """
        text = self.as_text(data)
        decoder = json.JSONDecoder()
        position, number = 0, 0
        while True:
            while position < len(text) and text[position] in " \t\r\n":
                position += 1
            if position >= len(text):
                return
            number += 1
            try:
                value, end = decoder.raw_decode(text, position)
            except (ValueError, RecursionError):
                self.fail(f"document {number}: not valid JSON")
                next_line = text.find("\n", position)
                if self.spec.bare_records and next_line >= 0:
                    position = next_line + 1  # one bad line in a JSON lines file
                    continue
                self.broken_at = position
                return
            if self.depth_ok(value, text[position:end], f"document {number}"):
                yield value
            position = end

    def null(self, value: str) -> str | None:
        return None if value in self.NULLS or value == "" else value

    @staticmethod
    def dump(value: Any) -> str:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


class JsonRecordsParser(RecordParser):
    """A JSON document holding a list of records (``Records`` in CloudTrail, ``records`` in Azure).

    A document cut off part way (a size cap, a half-written object) still yields the complete
    records before the cut: they are read one by one from the start of the record list.
    """

    MAX_SALVAGED: ClassVar[int] = 1_000_000

    def parse(self, data: str | bytes) -> Iterator[ParsedRecord]:
        index = 0
        for number, document in enumerate(self.documents(data), start=1):
            for record in self.records_in(document, number):
                if isinstance(record, dict):
                    yield ParsedRecord(index, record, self.dump(record))
                    index += 1
                else:
                    self.fail(f"document {number}: a record is not a JSON object")
        if self.broken_at is not None:
            for record in self.salvage(self.as_text(data), self.broken_at):
                yield ParsedRecord(index, record, self.dump(record))
                index += 1

    def salvage(self, text: str, start: int) -> Iterator[dict[str, Any]]:
        """Complete records at the start of a broken document's record list."""
        name = (self.spec.records_path or "").split(".")[-1]
        if name:
            match = re.compile(r'"' + re.escape(name) + r'"\s*:\s*\[').search(text, start)
            if match is None:
                return
            position = match.end()
        elif text.startswith("[", start):
            position = start + 1
        else:
            return
        decoder = json.JSONDecoder()
        found = 0
        while found < self.MAX_SALVAGED:
            while position < len(text) and text[position] in " \t\r\n,":
                position += 1
            try:
                value, end = decoder.raw_decode(text, position)
            except (ValueError, RecursionError):
                break
            if isinstance(value, dict) and self.depth_ok(value, text[position:end], "salvaged record"):
                found += 1
                yield value
            position = end
        if found:
            self.fail(f"kept {found} complete records from a broken document")

    def records_in(self, document: Any, number: int) -> list[Any]:
        if isinstance(document, list):
            return document
        if not isinstance(document, dict):
            self.fail(f"document {number}: not a JSON object or list")
            return []
        if not self.spec.records_path:
            return [document]
        node: Any = document
        for part in self.spec.records_path.split("."):
            node = node.get(part) if isinstance(node, dict) else None
        if isinstance(node, list):
            return node
        if self.spec.bare_records:
            return [document]
        self.fail(f"document {number}: no list at {self.spec.records_path!r}")
        return []


class JsonLinesParser(RecordParser):
    """One JSON object per line, or one JSON array of objects.

    The array form is what ``gcloud logging read --format=json`` and the Logs Explorer's JSON
    download write (often pretty-printed). Its items are read one at a time, so an array cut
    off by a size cap still yields every complete record before the cut.
    """

    def parse(self, data: str | bytes) -> Iterator[ParsedRecord]:
        text = self.as_text(data)
        start = len(text) - len(text.lstrip(" \t\r\n\ufeff"))
        if text.startswith("[", start):
            yield from self.array_items(text, start + 1)
            return
        index = 0
        for number, line in self.lines(text):
            record = self.load_json(line, f"line {number}")
            if record is None:
                continue
            if not isinstance(record, dict):
                self.fail(f"line {number}: not a JSON object")
                continue
            yield ParsedRecord(index, record, line)
            index += 1

    def array_items(self, text: str, position: int) -> Iterator[ParsedRecord]:
        decoder = json.JSONDecoder()
        index = 0
        while True:
            while position < len(text) and text[position] in " \t\r\n,":
                position += 1
            if position >= len(text) or text[position] == "]":
                return
            try:
                value, end = decoder.raw_decode(text, position)
            except (ValueError, RecursionError):
                self.fail(f"array item {index + 1}: not valid JSON (the array may be cut off)")
                return
            if not isinstance(value, dict):
                self.fail(f"array item {index + 1}: not a JSON object")
            elif self.depth_ok(value, text[position:end], f"array item {index + 1}"):
                yield ParsedRecord(index, value, self.dump(value))
                index += 1
            position = end


class HeaderDelimitedParser(RecordParser):
    """Columns with a header line naming them (VPC Flow Logs, any version and field order)."""

    HEADER = re.compile(r"^[A-Za-z][\w.-]*$")

    def split(self, line: str) -> list[str]:
        delimiter = self.spec.delimiter
        return line.split() if delimiter in (None, " ") else line.split(delimiter)

    def parse(self, data: str | bytes) -> Iterator[ParsedRecord]:
        names: list[str] | None = None
        index = 0
        for number, line in self.lines(data):
            if line.startswith("#"):
                continue
            values = self.split(line)
            if names is None:
                # The file's own header wins, so custom VPC Flow field orders just work.
                if all(self.HEADER.match(v) for v in values):
                    names = values
                    continue
                if not self.spec.fields:
                    self.fail(f"line {number}: no header line and no field names")
                    continue
                names = list(self.spec.fields)
            if len(values) != len(names):
                self.fail(f"line {number}: {len(values)} columns, header has {len(names)}")
                continue
            yield ParsedRecord(index, {n: self.null(v) for n, v in zip(names, values, strict=True)}, line)
            index += 1


class W3CParser(RecordParser):
    """W3C extended log format: ``#Fields:`` names the columns (CloudFront standard logs)."""

    def parse(self, data: str | bytes) -> Iterator[ParsedRecord]:
        names: list[str] | None = list(self.spec.fields) if self.spec.fields else None
        index = 0
        for number, line in self.lines(data):
            if line.startswith("#"):
                if line.startswith("#Fields:"):
                    names = line[len("#Fields:") :].split()
                continue
            if names is None:
                self.fail(f"line {number}: data before any #Fields line")
                continue
            values = line.split(self.spec.delimiter or "\t")
            if len(values) == 1 and len(names) > 1:
                values = line.split()
            if len(values) != len(names):
                self.fail(f"line {number}: {len(values)} columns, #Fields has {len(names)}")
                continue
            record: dict[str, JsonValue] = {n: self.null(v) for n, v in zip(names, values, strict=True)}
            if record.get("date") and record.get("time"):
                record["_datetime"] = f"{record['date']} {record['time']}"
            yield ParsedRecord(index, record, line)
            index += 1


class ZeekTsvParser(RecordParser):
    """Zeek's native TSV logs with ``#separator``, ``#fields`` and ``#path`` headers."""

    def parse(self, data: str | bytes) -> Iterator[ParsedRecord]:
        separator, unset, empty = "\t", "-", "(empty)"
        names: list[str] | None = None
        path: str | None = None
        index = 0
        for number, line in self.lines(data):
            if line.startswith("#"):
                key, _, rest = line[1:].partition(separator if not line.startswith("#separator") else " ")
                if key == "separator":
                    separator = self.unescape(rest.strip()) or "\t"
                elif key == "fields":
                    names = rest.split(separator)
                elif key == "path":
                    path = rest.strip()
                elif key == "unset_field":
                    unset = rest
                elif key == "empty_field":
                    empty = rest
                continue
            if names is None:
                self.fail(f"line {number}: data before any #fields line")
                continue
            values = line.split(separator)
            if len(values) != len(names):
                self.fail(f"line {number}: {len(values)} columns, #fields has {len(names)}")
                continue
            record: dict[str, JsonValue] = {
                n: (None if v in (unset, empty) else v) for n, v in zip(names, values, strict=True)
            }
            record["_path"] = path
            yield ParsedRecord(index, record, line)
            index += 1

    @staticmethod
    def unescape(text: str) -> str:
        """Zeek writes the separator as ``\\x09``."""
        try:
            return re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), text)
        except ValueError:
            return text


class QuotedDelimitedParser(RecordParser):
    """Space-separated columns with ``"quoted"`` and ``[bracketed]`` groups (ALB, ELB, S3 access logs)."""

    TOKEN = re.compile(r'"((?:[^"\\]|\\.)*)"|\[([^\]]*)\]|(\S+)')

    def parse(self, data: str | bytes) -> Iterator[ParsedRecord]:
        names = self.spec.fields or []
        index = 0
        for number, line in self.lines(data):
            tokens = [self.token(m) for m in self.TOKEN.finditer(line)]
            if not names or len(tokens) < max(1, len(names) // 2):
                self.fail(f"line {number}: {len(tokens)} columns, expected about {len(names)}")
                continue
            record: dict[str, JsonValue] = {n: self.null(v) for n, v in zip(names, tokens, strict=False)}
            if len(tokens) > len(names):
                record["_extra"] = list(tokens[len(names) :])
            yield ParsedRecord(index, record, line)
            index += 1

    @staticmethod
    def token(match: re.Match[str]) -> str:
        quoted, bracketed, plain = match.group(1), match.group(2), match.group(3)
        if quoted is not None:
            return quoted
        if bracketed is not None:
            return bracketed
        return plain or ""


@dataclass
class RegexParser(RecordParser):
    """One record per line from a regex with named groups (syslog, web access, S3 access logs)."""

    compiled: re.Pattern[str] | None = None

    def parse(self, data: str | bytes) -> Iterator[ParsedRecord]:
        if self.compiled is None:
            raise ValueError("a regex parser needs a compiled pattern")
        index = 0
        for number, line in self.lines(data):
            match = self.compiled.match(line)
            if match is None:
                self.fail(f"line {number}: does not match the pattern")
                continue
            record: dict[str, JsonValue] = {
                key: (self.null(value) if value is not None else None) for key, value in match.groupdict().items()
            }
            yield ParsedRecord(index, record, line)
            index += 1


class AzureFlowTuplesParser(RecordParser):
    """Azure NSG and VNet flow logs: one record per flow tuple, with the parent's fields copied in."""

    NSG = (
        "start_time", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "direction", "decision",
        "flow_state", "packets_src_to_dst", "bytes_src_to_dst", "packets_dst_to_src", "bytes_dst_to_src",
    )  # fmt: skip
    VNET = (
        "start_time", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "direction", "flow_state",
        "encryption", "packets_src_to_dst", "bytes_src_to_dst", "packets_dst_to_src", "bytes_dst_to_src",
    )  # fmt: skip
    PARENT = ("time", "category", "operationName", "resourceId", "macAddress", "targetResourceID", "flowLogVersion")

    def parse(self, data: str | bytes) -> Iterator[ParsedRecord]:
        index = 0
        for number, document in enumerate(self.documents(data), start=1):
            records = document.get("records") if isinstance(document, dict) else document
            if not isinstance(records, list):
                self.fail(f"document {number}: no records list")
                continue
            for record in records:
                if not isinstance(record, dict):
                    self.fail(f"document {number}: a record is not a JSON object")
                    continue
                for fields, raw in self.tuples(record):
                    yield ParsedRecord(index, fields, raw)
                    index += 1

    def tuples(self, record: dict[str, Any]) -> Iterator[tuple[dict[str, JsonValue], str]]:
        parent: dict[str, JsonValue] = {k: record[k] for k in self.PARENT if k in record}
        properties = record.get("properties") if isinstance(record.get("properties"), dict) else {}
        if isinstance(record.get("flowRecords"), dict):
            yield from self.groups(parent, "vnet", record["flowRecords"].get("flows"), "aclID", "flowGroups", self.VNET)
        elif isinstance(properties, dict) and "flows" in properties:
            parent["flowLogVersion"] = properties.get("Version", parent.get("flowLogVersion"))
            yield from self.groups(parent, "nsg", properties.get("flows"), "rule", "flows", self.NSG)
        else:
            self.fail("record has neither properties.flows nor flowRecords.flows")

    def groups(
        self,
        parent: dict[str, JsonValue],
        kind: str,
        flows: Any,
        outer_key: str,
        inner_key: str,
        names: tuple[str, ...],
    ) -> Iterator[tuple[dict[str, JsonValue], str]]:
        if not isinstance(flows, list):
            self.fail(f"{kind} record: flows is not a list")
            return
        for flow in flows:
            if not isinstance(flow, dict) or not isinstance(flow.get(inner_key), list):
                self.fail(f"{kind} record: bad flow entry")
                continue
            for group in flow[inner_key]:
                if not isinstance(group, dict) or not isinstance(group.get("flowTuples"), list):
                    self.fail(f"{kind} record: bad flow group")
                    continue
                for text in group["flowTuples"]:
                    values = str(text).split(",")
                    if len(values) < 8:
                        self.fail(f"{kind} record: flow tuple has {len(values)} fields")
                        continue
                    fields = dict(parent)
                    fields.update(
                        flow_kind=kind,
                        rule=group.get("rule", flow.get("rule")),
                        acl_id=flow.get(outer_key) if outer_key == "aclID" else None,
                        mac=group.get("mac"),
                    )
                    fields.update({n: (v or None) for n, v in zip(names, values, strict=False)})
                    yield fields, str(text)


class EvtxParser(RecordParser):
    """Binary Windows ``.evtx`` files, through ``python-evtx`` when it is installed."""

    NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    # What corrupt files make python-evtx raise besides its own exceptions (added in ``_library_errors``).
    BASE_ERRORS: ClassVar[tuple[type[Exception], ...]] = (
        ValueError,
        OSError,
        LookupError,
        ArithmeticError,
        TypeError,
        AttributeError,
        struct.error,
    )

    @classmethod
    def _library_errors(cls) -> tuple[type[Exception], ...]:
        """The standard errors plus python-evtx's own base exception, when the library has one."""
        try:
            own = importlib.import_module("Evtx.BinaryParser").BinaryParserException
        except (ImportError, AttributeError):
            return cls.BASE_ERRORS
        return (*cls.BASE_ERRORS, own)

    def parse(self, data: str | bytes) -> Iterator[ParsedRecord]:
        try:
            from Evtx.Evtx import FileHeader  # type: ignore[import-not-found]
        except ImportError:
            raise ToolUnavailable(
                "reading binary .evtx files needs python-evtx", install_hint="pip install python-evtx"
            ) from None
        if isinstance(data, str):
            self.fail("evtx data must be binary")
            return
        index = 0
        errors = self._library_errors()
        try:
            header = FileHeader(data, 0)
            chunks = list(header.chunks())
        except errors:  # python-evtx raises its own and struct errors on corrupt files
            self.fail("not a readable evtx file")
            return
        for chunk in chunks:
            try:
                records = list(chunk.records())
            except errors:
                self.fail("corrupt evtx chunk")
                continue
            for record in records:
                try:
                    xml = record.xml()
                except errors:
                    self.fail("corrupt evtx record")
                    continue
                fields = self.fields_from_xml(xml)
                if fields is None:
                    continue
                yield ParsedRecord(index, fields, xml[: self.max_line])
                index += 1

    def fields_from_xml(self, xml: str) -> dict[str, JsonValue] | None:
        """Flatten one event's XML into the same shape ``windows_json`` reads.

        defusedxml refuses DTDs, entity expansion and external references, so a crafted record
        cannot blow up memory or reach the network.
        """
        try:
            root = parse_xml(xml, forbid_dtd=True)
        except (ParseError, DefusedXmlException, ValueError):
            self.fail("evtx record is not valid, safe XML")
            return None
        system = root.find(f"{self.NS}System")
        fields: dict[str, JsonValue] = {}
        if system is not None:
            for name in ("EventID", "Channel", "Computer", "Level", "EventRecordID"):
                node = system.find(f"{self.NS}{name}")
                fields[name] = node.text if node is not None else None
            created = system.find(f"{self.NS}TimeCreated")
            fields["TimeCreated"] = created.get("SystemTime") if created is not None else None
        event_data: dict[str, JsonValue] = {}
        data_node = root.find(f"{self.NS}EventData")
        if data_node is not None:
            for position, item in enumerate(data_node):
                event_data[item.get("Name") or f"Data{position}"] = item.text
        fields["EventData"] = event_data
        return fields


_PARSERS: dict[str, type[RecordParser]] = {
    "json_records": JsonRecordsParser,
    "json_lines": JsonLinesParser,
    "header_delimited": HeaderDelimitedParser,
    "w3c": W3CParser,
    "zeek_tsv": ZeekTsvParser,
    "quoted_delimited": QuotedDelimitedParser,
    "regex": RegexParser,
    "azure_flow_tuples": AzureFlowTuplesParser,
    "evtx": EvtxParser,
}
