"""Line parsers for syslog, Zeek and Suricata EVE, and the selector that picks one per line.

A bad line never raises: it becomes a record flagged ``malformed`` so counts still add up.
"""

from __future__ import annotations

import calendar
import json
import math
import re
from abc import ABC, abstractmethod
from collections.abc import Iterable, Iterator
from datetime import datetime
from typing import Any, ClassVar

from gva.tools.logs.records import FieldValue, LogRecord

MONTHS = {name: i for i, name in enumerate(calendar.month_abbr) if name}


class LogParser(ABC):
    """One log format. ``sniff`` says whether a line looks like it; ``parse_line`` reads it."""

    MAX_FIELDS = 200
    MAX_FIELD_CHARS = 2048
    MAX_DEPTH = 8

    @abstractmethod
    def sniff(self, line: str) -> bool: ...

    @abstractmethod
    def parse_line(self, line: str, line_no: int, source: str) -> LogRecord | None:
        """Return a record, or None for lines that carry no event (such as Zeek headers)."""

    @classmethod
    def clean_value(cls, value: Any) -> FieldValue:
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, int):
            return value if abs(value) < 2**63 else str(value)[: cls.MAX_FIELD_CHARS]
        if isinstance(value, float):
            return value if math.isfinite(value) else str(value)
        return str(value)[: cls.MAX_FIELD_CHARS]

    @classmethod
    def flatten(cls, obj: Any) -> dict[str, FieldValue]:
        """Flatten nested JSON to dotted keys without recursion, bounded in depth and size."""
        out: dict[str, FieldValue] = {}
        stack: list[tuple[str, Any, int]] = [("", obj, 0)]
        while stack and len(out) < cls.MAX_FIELDS:
            prefix, value, depth = stack.pop()
            if isinstance(value, dict) and depth < cls.MAX_DEPTH:
                stack.extend(
                    (f"{prefix}.{k}" if prefix else str(k), v, depth + 1) for k, v in reversed(list(value.items()))
                )
            elif isinstance(value, list) and depth < cls.MAX_DEPTH:
                stack.extend((f"{prefix}.{i}", v, depth + 1) for i, v in reversed(list(enumerate(value[:20]))))
            elif prefix:
                out[prefix] = cls.clean_value(json.dumps(value) if isinstance(value, (dict, list)) else value)
        return out

    @staticmethod
    def load_json(line: str) -> dict[str, Any] | None:
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            return None
        return obj if isinstance(obj, dict) else None

    @staticmethod
    def as_int(value: Any) -> int | None:
        try:
            return int(value)
        except (TypeError, ValueError, OverflowError):
            return None

    @staticmethod
    def iso_ts(value: Any) -> float | None:
        try:
            return datetime.fromisoformat(str(value)).timestamp()
        except (TypeError, ValueError, OverflowError, OSError):
            return None


class SyslogParser(LogParser):
    """RFC 5424 and the older BSD (RFC 3164) layout."""

    # Structured data is "-" or one or more [..] elements; inside an element "]" only appears
    # escaped. Each element matches exactly one way, so a hostile "[][][]...x" line cannot
    # make the engine try every split (the old "(?:\[.*?\])+" was exponential on it).
    RFC5424 = re.compile(
        r"^<(\d{1,3})>(\d{1,2}) (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:\[(?:[^\]\\]|\\.)*\])+)(?: (.*))?$", re.DOTALL
    )
    RFC3164 = re.compile(
        r"^(?:<(\d{1,3})>)?([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)\s+(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:\s?(.*)$"
    )

    def __init__(self, year: int = 1970) -> None:
        # BSD syslog has no year, so the caller says which one to assume.
        self.year = year

    def sniff(self, line: str) -> bool:
        return bool(self.RFC5424.match(line) or self.RFC3164.match(line))

    def parse_line(self, line: str, line_no: int, source: str) -> LogRecord | None:
        m = self.RFC5424.match(line)
        if m:
            _, _, stamp, host, app, procid, msgid, sd, msg = m.groups()
            fields: dict[str, FieldValue] = {"pri": self.as_int(m.group(1)), "msgid": msgid, "procid": procid}
            if sd != "-":
                fields["structured_data"] = sd[: self.MAX_FIELD_CHARS]
            return LogRecord(
                line_no=line_no, source_file=source, kind="syslog", ts=self.iso_ts(stamp),
                host=None if host == "-" else host, program=None if app == "-" else app,
                message=msg or "", fields=fields,
            )  # fmt: skip
        m = self.RFC3164.match(line)
        if m is None:
            return None
        pri, mon, day, hh, mm, ss, host, prog, pid, msg = m.groups()
        ts: float | None
        try:
            ts = float(calendar.timegm((self.year, MONTHS[mon], int(day), int(hh), int(mm), int(ss))))
        except (KeyError, ValueError, OverflowError):
            ts = None
        fields = {"pri": self.as_int(pri), "pid": self.as_int(pid)}
        return LogRecord(
            line_no=line_no,
            source_file=source,
            kind="syslog",
            ts=ts,
            host=host,
            program=prog,
            message=msg,
            fields=fields,
        )


class ZeekParser(LogParser):
    """Zeek logs, either tab-separated with a ``#fields`` header or one JSON object per line."""

    UNSET: ClassVar[set[str]] = {"-", "(empty)", ""}

    def __init__(self) -> None:
        self.columns: list[str] = []

    def sniff(self, line: str) -> bool:
        if line.startswith("#"):
            return line.startswith(
                (
                    "#separator",
                    "#fields",
                    "#types",
                    "#path",
                    "#open",
                    "#close",
                    "#set_separator",
                    "#empty_field",
                    "#unset_field",
                )
            )
        if self.columns and "\t" in line:
            return True
        if line.startswith("{"):
            obj = self.load_json(line)
            return obj is not None and "event_type" not in obj and ("uid" in obj or "id.orig_h" in obj or "id" in obj)
        return False

    def parse_line(self, line: str, line_no: int, source: str) -> LogRecord | None:
        if line.startswith("#"):
            if line.startswith("#fields"):
                self.columns = line.split("\t")[1:]
            return None
        if line.startswith("{"):
            obj = self.load_json(line)
            if obj is None:
                return None
            raw = self.flatten(obj)  # nested {"id": {"orig_h": ...}} becomes "id.orig_h"
        else:
            parts = line.split("\t")
            raw = {
                col: self.clean_value(None if val in self.UNSET else val)
                for col, val in zip(self.columns, parts, strict=False)
            }

        def get(key: str) -> FieldValue:
            """A field's value, with an empty string counted as missing."""
            value = raw.get(key)
            return None if value == "" else value

        ts = raw.get("ts")
        try:
            tsf: float | None = float(ts) if ts is not None else None
        except (TypeError, ValueError):
            tsf = None
        if tsf is not None and not math.isfinite(tsf):
            tsf = None
        return LogRecord(
            line_no=line_no, source_file=source, kind="zeek", ts=tsf,
            src_ip=_s(get("id.orig_h")), dst_ip=_s(get("id.resp_h")),
            src_port=self.as_int(get("id.orig_p")), dst_port=self.as_int(get("id.resp_p")),
            proto=_s(get("proto")), uid=_s(get("uid")), community_id=_s(get("community_id")),
            signature=_s(get("note")), message=_s(get("msg")) or "", fields=raw,
        )  # fmt: skip


class EveParser(LogParser):
    """Suricata EVE JSON (one object per line, with an ``event_type``)."""

    def sniff(self, line: str) -> bool:
        if not line.startswith("{"):
            return False
        obj = self.load_json(line)
        return obj is not None and "event_type" in obj

    def parse_line(self, line: str, line_no: int, source: str) -> LogRecord | None:
        obj = self.load_json(line)
        if obj is None:
            return None
        flat = self.flatten(obj)
        alert_obj = obj.get("alert")
        alert: dict[str, Any] = alert_obj if isinstance(alert_obj, dict) else {}
        is_alert = obj.get("event_type") == "alert"
        return LogRecord(
            line_no=line_no, source_file=source, kind="eve_alert" if is_alert else "eve_other",
            ts=self.iso_ts(obj.get("timestamp")),
            src_ip=_s(obj.get("src_ip")), dst_ip=_s(obj.get("dest_ip")),
            src_port=self.as_int(obj.get("src_port")), dst_port=self.as_int(obj.get("dest_port")),
            proto=_s(obj.get("proto")), community_id=_s(obj.get("community_id")),
            signature=_s(alert.get("signature")), signature_id=self.as_int(alert.get("signature_id")),
            sev_hint=self.as_int(alert.get("severity")), message=_s(alert.get("signature")) or "", fields=flat,
        )  # fmt: skip


def _s(value: Any) -> str | None:
    return None if value is None else str(value)[: LogParser.MAX_FIELD_CHARS]


class ParserSelector:
    """Picks a parser for every line, so a folder of mixed formats still works."""

    def __init__(self, fmt: str = "auto", max_line_bytes: int = 65_536, year: int = 1970) -> None:
        self.max_line_bytes = max_line_bytes
        everything: dict[str, LogParser] = {"eve": EveParser(), "zeek": ZeekParser(), "syslog": SyslogParser(year)}
        self.parsers = list(everything.values()) if fmt == "auto" else [everything[fmt]]

    def parse_stream(self, lines: Iterable[str], source: str) -> Iterator[LogRecord]:
        for line_no, raw in enumerate(lines, 1):
            line = raw.lstrip("\ufeff").rstrip("\r\n")
            if not line.strip():
                continue
            truncated = len(line) > self.max_line_bytes
            if truncated:
                line = line[: self.max_line_bytes]
            record = self._parse(line, line_no, source)
            if record is None:
                continue
            if truncated:
                record.truncated = True
                record.malformed = True
            yield record

    def _parse(self, line: str, line_no: int, source: str) -> LogRecord | None:
        for parser in self.parsers:
            if not parser.sniff(line):
                continue
            try:
                record = parser.parse_line(line, line_no, source)
            # Crash barrier: a bug in one format's parser must not stop the whole file.
            except (ValueError, KeyError, IndexError, TypeError, AttributeError, OverflowError):
                record = None
            if record is not None or line.startswith("#"):
                return record
        return LogRecord(line_no=line_no, source_file=source, kind="syslog", message=line, malformed=True)
