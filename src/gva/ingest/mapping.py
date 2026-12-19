"""Mapping specs: the one description of how a log format becomes OCSF events.

Built-in formats, reviewed user specs and specs an LLM proposes for an unknown format are all
``MappingSpec`` objects, and all of them go through the same ``SpecCompiler``. The compiler is
the safety gate: it refuses targets that are not OCSF attributes, unknown event classes, and
regular expressions that could backtrack for ever. A spec that passes becomes a
``CompiledMapping``, which turns parsed records into OCSF events without any model involved.
"""

from __future__ import annotations

import ipaddress
import json
import re

# The regex parser's own modules: typeshed stubs only their deprecated aliases (sre_parse,
# sre_constants), which warn on import, so mypy sees these two as untyped.
import re._constants as sre_constants  # type: ignore[import-not-found]
import re._parser as sre_parser  # type: ignore[import-not-found]
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from typing import Any, ClassVar, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError, field_validator, model_validator

from gva.errors import ConfigError
from gva.ingest.ocsf import CLASSES, MAX_TIME_MS, AttributeDictionary, OcsfEvent, OcsfObject, validate_event
from gva.ingest.parsers import ParsedRecord, ParserSpec, RecordParser

__all__ = [
    "ClassRule",
    "CompiledMapping",
    "FieldMap",
    "MappedRecord",
    "MappingSpec",
    "ParserSpec",
    "PatternChecker",
    "SpecCompiler",
    "SpecSafetyError",
    "ValueTransformer",
    "YamlGuard",
]

Transform = Literal[
    "none",
    "str",
    "int",
    "float",
    "lower",
    "upper",
    "epoch_s",
    "epoch_ms",
    "iso8601",
    "clf_time",
    "w3c_datetime",
    "syslog_time",
    "auto_time",
    "ip",
    "bool",
    "map",
]
_PATH = r"^[^\s\x00-\x1f]{1,256}$"
# Targets every event class accepts, whatever else the spec maps.
_TIME_TARGETS = frozenset({"time", "start_time", "end_time"})
# Columns the event store indexes, with the OCSF paths used when the spec names no source path.
INDEX_FALLBACKS: dict[str, tuple[str, ...]] = {
    "principal": ("actor.user.uid", "actor.user.name", "user.uid", "user.name"),
    "operation": ("api.operation",),
    "service": ("api.service.name",),
    "error_code": ("api.response.error",),
    "src_ip": ("src_endpoint.ip",),
    "region": ("cloud.region",),
}
MAX_UNMAPPED = 200
MAX_INDEX_VALUE = 512
# Values some formats write in their error-code field when nothing went wrong. The error_code
# column is about failures, so these become NULL there (the raw value stays in the event).
SUCCESS_CODES = frozenset(
    {"0", "ok", "success", "succeeded", "noerror", "none", "-", "created", "accepted", "nocontent"}
)


class SpecSafetyError(ConfigError):
    """A mapping spec is unsafe or invalid. The message names the offending field."""


class FieldMap(BaseModel):
    """Copy one source field into one OCSF attribute, optionally converting it on the way."""

    model_config = ConfigDict(extra="forbid")

    source: str = Field(pattern=_PATH, description="Dotted path of the field in the parsed record")
    target: str = Field(pattern=r"^[a-z_][a-z0-9_.]{0,127}$", description="Dotted OCSF attribute path")
    transform: Transform = Field("none", description="How to convert the value before it is stored")
    value_map: dict[str, JsonValue] | None = Field(None, description="Lookup table used by transform 'map'")

    @field_validator("value_map")
    @classmethod
    def _cap_value_map(cls, value: dict[str, JsonValue] | None) -> dict[str, JsonValue] | None:
        if value is not None and len(value) > 256:
            raise ValueError("value_map may hold at most 256 entries")
        return value


class ClassRule(BaseModel):
    """Pick an event class when a source field equals one of some values or matches a pattern."""

    model_config = ConfigDict(extra="forbid")

    field: str = Field(pattern=_PATH, description="Dotted path of the field to test")
    equals: list[str] | None = Field(None, max_length=256, description="Exact values that select this class")
    matches: str | None = Field(None, max_length=2000, description="Regex searched in the field value")
    class_uid: int = Field(description="OCSF class chosen when the rule matches")
    activity_id: int = Field(0, ge=0, le=99, description="OCSF activity chosen when the rule matches")

    @model_validator(mode="after")
    def _one_test(self) -> ClassRule:
        if (self.equals is None) == (self.matches is None):
            raise ValueError("a class rule needs exactly one of 'equals' or 'matches'")
        return self


class MappingSpec(BaseModel):
    """How one log format is parsed and mapped to OCSF 1.1.0.

    ``reasoning`` comes first so a model explains itself before it commits to a mapping. The
    five index paths (``principal`` and friends) name the source fields the event store keeps
    in its own columns; when one is missing the store falls back to the mapped OCSF value.
    """

    model_config = ConfigDict(extra="forbid")

    reasoning: str = Field("", max_length=4000, description="Why the mapping looks the way it does")
    name: str = Field(pattern=r"^[a-z][a-z0-9_]{1,48}$", description="Short format name, e.g. cloudtrail")
    version: int = Field(1, ge=1, le=10_000)
    origin: Literal["builtin", "llm", "user"] = "user"
    parser: ParserSpec
    default_class_uid: int = Field(description="OCSF class used when no class rule matches")
    default_activity_id: int = Field(0, ge=0, le=99)
    class_rules: list[ClassRule] = Field(default_factory=list, max_length=64)
    fields: list[FieldMap] = Field(max_length=256)
    constants: dict[str, JsonValue] = Field(default_factory=dict, description="Fixed OCSF values, e.g. cloud.provider")
    principal: str | None = Field(None, pattern=_PATH, description="Source path of the acting identity")
    operation: str | None = Field(None, pattern=_PATH, description="Source path of the API operation or action")
    service: str | None = Field(None, pattern=_PATH, description="Source path of the service called")
    error_code: str | None = Field(None, pattern=_PATH, description="Source path of the error code")
    src_ip: str | None = Field(None, pattern=_PATH, description="Source path of the client IP address")
    region: str | None = Field(None, pattern=_PATH, description="Source path of the cloud region")

    @field_validator("constants")
    @classmethod
    def _cap_constants(cls, value: dict[str, JsonValue]) -> dict[str, JsonValue]:
        if len(value) > 64:
            raise ValueError("at most 64 constants")
        return value

    def classes(self) -> list[int]:
        """Every event class this spec can produce."""
        return list(dict.fromkeys([self.default_class_uid, *(rule.class_uid for rule in self.class_rules)]))


class TransformError(ValueError):
    """A value could not be converted the way its field map asks."""


class ValueTransformer:
    """Converts one source value as a ``FieldMap.transform`` asks. Pure: no clock, no I/O."""

    MONTHS: ClassVar[dict[str, int]] = {
        name: number
        for number, name in enumerate(
            ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), start=1
        )
    }
    CLF = re.compile(r"^(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s+([+-])(\d{2}):?(\d{2}))?$")
    SYSLOG = re.compile(r"^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?$")
    FRACTION = re.compile(r"(\.\d{6})\d+")
    TRUE = frozenset({"true", "yes", "y", "1", "on", "success"})
    FALSE = frozenset({"false", "no", "n", "0", "off", "failure"})

    def apply(self, rule: FieldMap, value: Any, year: int | None) -> Any:
        """Return the converted value. Raises ``TransformError`` when it cannot be converted."""
        if value is None:
            return None
        handler = getattr(self, f"_t_{rule.transform}")
        try:
            return handler(value, rule, year)
        except TransformError:
            raise
        except (ValueError, TypeError, OverflowError) as exc:
            raise TransformError(f"{rule.transform}: {str(exc)[:120]}") from None

    @staticmethod
    def text(value: Any) -> str:
        if isinstance(value, str):
            return value
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    def _t_none(self, value: Any, rule: FieldMap, year: int | None) -> Any:
        return value

    def _t_str(self, value: Any, rule: FieldMap, year: int | None) -> str:
        return self.text(value)

    def _t_lower(self, value: Any, rule: FieldMap, year: int | None) -> str:
        return self.text(value).lower()

    def _t_upper(self, value: Any, rule: FieldMap, year: int | None) -> str:
        return self.text(value).upper()

    def _t_int(self, value: Any, rule: FieldMap, year: int | None) -> int:
        if isinstance(value, bool):
            raise TransformError("int: a boolean is not a number")
        if isinstance(value, int):
            return value
        number = float(str(value).strip())
        if not number.is_integer():
            raise TransformError("int: not a whole number")
        return int(number)

    def _t_float(self, value: Any, rule: FieldMap, year: int | None) -> float:
        if isinstance(value, bool):
            raise TransformError("float: a boolean is not a number")
        number = float(str(value).strip())
        if number != number or number in (float("inf"), float("-inf")):
            raise TransformError("float: not a finite number")
        return number

    def _t_bool(self, value: Any, rule: FieldMap, year: int | None) -> bool:
        if isinstance(value, bool):
            return value
        text = self.text(value).strip().lower()
        if text in self.TRUE:
            return True
        if text in self.FALSE:
            return False
        raise TransformError("bool: not a yes/no value")

    def _t_ip(self, value: Any, rule: FieldMap, year: int | None) -> str:
        text = self.text(value).strip()
        if text.startswith("[") and "]" in text:  # "[::1]:443"
            text = text[1 : text.index("]")]
        elif text.count(":") == 1 and "." in text:  # "10.0.0.1:443"
            text = text.split(":", 1)[0]
        return str(ipaddress.ip_address(text))

    def _t_map(self, value: Any, rule: FieldMap, year: int | None) -> Any:
        table = rule.value_map or {}
        key = self.text(value)
        if key not in table:
            raise TransformError("map: value not in value_map")
        return table[key]

    def _t_epoch_s(self, value: Any, rule: FieldMap, year: int | None) -> int:
        return self.check_time(round(self._t_float(value, rule, year) * 1000))

    def _t_epoch_ms(self, value: Any, rule: FieldMap, year: int | None) -> int:
        return self.check_time(round(self._t_float(value, rule, year)))

    def _t_iso8601(self, value: Any, rule: FieldMap, year: int | None) -> int:
        return self.check_time(self.ms(self.parse_iso(self.text(value))))

    def _t_w3c_datetime(self, value: Any, rule: FieldMap, year: int | None) -> int:
        # "2026-12-16 10:00:00" or "2026-12-16\t10:00:00"; W3C logs are UTC.
        return self.check_time(self.ms(self.parse_iso(" ".join(self.text(value).split()))))

    def _t_clf_time(self, value: Any, rule: FieldMap, year: int | None) -> int:
        match = self.CLF.match(self.text(value).strip().strip("[]"))
        if match is None:
            raise TransformError("clf_time: expected 10/Oct/2000:13:55:36 -0700")
        day, month_name, year_text, hour, minute, second, sign, off_h, off_m = match.groups()
        month = self.MONTHS.get(month_name.lower())
        if month is None:
            raise TransformError("clf_time: unknown month")
        offset = timedelta(hours=int(off_h or 0), minutes=int(off_m or 0))
        zone = timezone(-offset if sign == "-" else offset)
        moment = datetime(int(year_text), month, int(day), int(hour), int(minute), int(second), tzinfo=zone)
        return self.check_time(self.ms(moment))

    def _t_syslog_time(self, value: Any, rule: FieldMap, year: int | None) -> int:
        text = " ".join(self.text(value).split())
        match = self.SYSLOG.match(text)
        if match is None:  # RFC 5424 uses ISO 8601
            return self._t_iso8601(text, rule, year)
        if year is None:
            raise TransformError("syslog_time: the line has no year and the object has no date")
        month = self.MONTHS.get(match[1].lower())
        if month is None:
            raise TransformError("syslog_time: unknown month")
        micro = int((match[6] or "0").ljust(6, "0"))
        moment = datetime(year, month, int(match[2]), int(match[3]), int(match[4]), int(match[5]), micro, tzinfo=UTC)
        return self.check_time(self.ms(moment))

    AUTO_LAYOUTS: ClassVar[tuple[str, ...]] = (
        "%Y/%m/%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S,%f",
        "%a %b %d %H:%M:%S.%f %Y",
        "%a %b %d %H:%M:%S %Y",
        "%d/%b/%Y:%H:%M:%S %z",
    )

    def _t_auto_time(self, value: Any, rule: FieldMap, year: int | None) -> int:
        """Epoch seconds or milliseconds, ISO 8601, or a common app or web server layout (UTC if no zone)."""
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            number = float(value)
            return self.check_time(round(number if number > 1e11 else number * 1000))
        text = " ".join(self.text(value).strip().strip("[]").split())
        if re.fullmatch(r"\d{9,13}(?:\.\d+)?", text):
            return self._t_auto_time(float(text), rule, year)
        try:
            return self.check_time(self.ms(self.parse_iso(text.replace(",", "."))))
        except ValueError:
            pass
        for layout in self.AUTO_LAYOUTS:
            try:
                moment = datetime.strptime(text, layout)
            except ValueError:
                continue
            return self.check_time(self.ms(moment if moment.tzinfo else moment.replace(tzinfo=UTC)))
        raise TransformError("auto_time: no known time layout")

    def parse_iso(self, text: str) -> datetime:
        cleaned = self.FRACTION.sub(r"\1", text.strip())
        if cleaned.endswith(("Z", "z")):
            cleaned = cleaned[:-1] + "+00:00"
        moment = datetime.fromisoformat(cleaned)
        return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)

    @staticmethod
    def ms(moment: datetime) -> int:
        return int(moment.timestamp() * 1000)

    @staticmethod
    def check_time(ms: int) -> int:
        if not 0 <= ms <= MAX_TIME_MS:
            raise TransformError("time out of range (before 1970 or after 2200)")
        return ms


class PatternChecker:
    """Refuses regular expressions that can backtrack catastrophically.

    Rules: at most 2000 characters, must compile, no backreferences, and no unbounded repeat
    (``*``, ``+``, ``{n,}``) that contains another unbounded repeat or an alternation. Those
    shapes (``(a+)+``, ``(a|aa)*``, ``(\\w+\\s?)*``) are the classic exponential cases. Two
    unbounded repeats directly next to each other (``\\S+\\S+``) are refused too.
    """

    MAX_LENGTH = 2000
    _REPEATS = frozenset({sre_constants.MAX_REPEAT, sre_constants.MIN_REPEAT, sre_constants.POSSESSIVE_REPEAT})
    _BACKREFS = frozenset(
        {
            sre_constants.GROUPREF,
            sre_constants.GROUPREF_EXISTS,
            sre_constants.GROUPREF_IGNORE,
            sre_constants.GROUPREF_LOC_IGNORE,
            sre_constants.GROUPREF_UNI_IGNORE,
        }
    )

    def check(self, pattern: str, where: str) -> re.Pattern[str]:
        """Compile ``pattern`` or raise ``SpecSafetyError`` naming ``where``."""
        if len(pattern) > self.MAX_LENGTH:
            raise SpecSafetyError(f"{where}: pattern longer than {self.MAX_LENGTH} characters")
        try:
            compiled = re.compile(pattern)
            tree = sre_parser.parse(pattern)
        except (re.error, RecursionError, OverflowError) as exc:
            raise SpecSafetyError(f"{where}: pattern does not compile ({str(exc)[:100]})") from None
        problem = self._problem(list(tree), inside_unbounded=False)
        if problem:
            raise SpecSafetyError(f"{where}: {problem}")
        return compiled

    def _problem(self, items: list[Any], inside_unbounded: bool) -> str | None:
        previous_ends_unbounded = False
        for op, arg in items:
            if op in self._BACKREFS:
                return "backreferences are not allowed"
            if previous_ends_unbounded and self._edge([(op, arg)], first=True):
                return "two unbounded repeats next to each other can backtrack for ever"
            previous_ends_unbounded = self._edge([(op, arg)], first=False)
            if op in self._REPEATS:
                _low, high, body = arg
                unbounded = high == sre_constants.MAXREPEAT
                if unbounded and inside_unbounded:
                    return "an unbounded repeat inside another unbounded repeat can backtrack for ever"
                problem = self._problem(list(body), inside_unbounded or unbounded)
            else:
                problem = self._descend(op, arg, inside_unbounded)
            if problem:
                return problem
        return None

    def _edge(self, items: list[Any], first: bool) -> bool:
        """Whether the sequence starts (``first``) or ends with an unbounded repeat, through groups."""
        if not items:
            return False
        op, arg = items[0] if first else items[-1]
        if op in self._REPEATS:
            return bool(arg[1] == sre_constants.MAXREPEAT)
        if op is sre_constants.SUBPATTERN:
            return self._edge(list(arg[3]), first)
        if op is sre_constants.ATOMIC_GROUP:
            return self._edge(list(arg), first)
        return False

    def _descend(self, op: Any, arg: Any, inside_unbounded: bool) -> str | None:
        if op is sre_constants.BRANCH:
            if inside_unbounded:
                return "an alternation inside an unbounded repeat can backtrack for ever"
            for branch in arg[1]:
                problem = self._problem(list(branch), inside_unbounded)
                if problem:
                    return problem
        elif op is sre_constants.SUBPATTERN:
            return self._problem(list(arg[3]), inside_unbounded)
        elif op is sre_constants.ATOMIC_GROUP:
            return self._problem(list(arg), inside_unbounded)
        elif op in (sre_constants.ASSERT, sre_constants.ASSERT_NOT):
            return self._problem(list(arg[1]), inside_unbounded)
        return None


@dataclass(frozen=True, slots=True)
class MappedRecord:
    """One parsed record after mapping.

    ``event`` is None when the record could not become a valid event (for example a missing or
    impossible timestamp); ``error`` then says why, and the record is still stored raw.
    ``index`` holds the values the event store keeps in its own columns.
    """

    event: OcsfEvent | None
    error: str | None
    fields: dict[str, JsonValue]
    index: dict[str, str | None] = field(default_factory=dict)
    raw: str = ""

    @property
    def time_invalid(self) -> bool:
        return self.event is None and (self.error or "").startswith("time:")


class CompiledMapping:
    """A checked spec, ready to parse text and map each record. Built only by ``SpecCompiler``."""

    def __init__(
        self,
        spec: MappingSpec,
        dictionary: AttributeDictionary,
        pattern: re.Pattern[str] | None,
        rule_patterns: list[re.Pattern[str] | None],
    ) -> None:
        self.spec = spec
        self._dictionary = dictionary
        self._pattern = pattern
        self._rule_patterns = rule_patterns
        self._transformer = ValueTransformer()
        self._sources = {rule.source for rule in spec.fields}

    def parser(self) -> RecordParser:
        """A fresh parser for one object (parsers count errors per object)."""
        parser = RecordParser.for_spec(self.spec.parser, self._pattern)
        if self.spec.origin != "builtin":
            # Patterns from models and users are checked, but long lines stay the worst case for
            # any backtracking engine, so untrusted patterns see shorter lines.
            parser.MAX_LINE = 8 * 1024  # type: ignore[misc]
        return parser

    def map(self, record: ParsedRecord, year: int | None = None) -> MappedRecord:
        """Map one parsed record. ``year`` fills in syslog timestamps that carry no year."""
        class_uid, activity_id = self._choose_class(record.fields)
        event_data: dict[str, Any] = {"class_uid": class_uid, "activity_id": activity_id}
        unmapped: dict[str, JsonValue] = {}
        time_error: str | None = None
        for key, value in self.spec.constants.items():
            if self._dictionary.has(key, class_uid):
                self._set(event_data, key, value)
        for rule in self.spec.fields:
            value = lookup(record.fields, rule.source)
            if value is None:
                if rule.target == "time" and time_error is None:
                    time_error = f"time: {rule.source} is missing"
                continue
            try:
                converted = self._transformer.apply(rule, value, year)
            except TransformError as exc:
                if rule.target in _TIME_TARGETS:
                    if rule.target == "time" and time_error is None:
                        time_error = f"time: {exc}"
                    continue
                unmapped[rule.source] = value
                continue
            if rule.target in _TIME_TARGETS and (not isinstance(converted, int) or isinstance(converted, bool)):
                if rule.target == "time" and time_error is None:
                    time_error = "time: the value is not a timestamp (use an epoch or date transform)"
                continue
            if self._dictionary.has(rule.target, class_uid):
                self._set(event_data, rule.target, converted)
            else:
                unmapped[rule.source] = value
        if "time" in event_data:
            time_error = None
        elif time_error is None:
            time_error = "time: no field maps to time"
        for key, value in flatten(record.fields):
            if len(unmapped) >= MAX_UNMAPPED:
                break
            if key not in self._sources:
                unmapped.setdefault(key, value)
        event_data["raw_data"] = record.raw
        event_data["unmapped"] = unmapped
        event_data.setdefault("metadata", {})["version"] = "1.1.0"
        event: OcsfEvent | None = None
        error = time_error
        if time_error is None:
            try:
                event = validate_event(event_data)
            except (ValidationError, ValueError) as exc:
                error = self._describe(exc)
        return MappedRecord(event, error, record.fields, self._index(record.fields, event), record.raw)

    def _choose_class(self, fields: dict[str, JsonValue]) -> tuple[int, int]:
        for rule, pattern in zip(self.spec.class_rules, self._rule_patterns, strict=True):
            value = lookup(fields, rule.field)
            if value is None:
                continue
            text = ValueTransformer.text(value)[:1024]
            if rule.equals is not None and text in rule.equals:
                return rule.class_uid, rule.activity_id
            if pattern is not None and pattern.search(text):
                return rule.class_uid, rule.activity_id
        return self.spec.default_class_uid, self.spec.default_activity_id

    @staticmethod
    def _set(data: dict[str, Any], path: str, value: Any) -> None:
        parts = path.split(".")
        node = data
        for part in parts[:-1]:
            child = node.get(part)
            if not isinstance(child, dict):
                child = node[part] = {}
            node = child
        if parts[-1] in ("types",) and not isinstance(value, list):
            value = [value]
        node[parts[-1]] = value

    def _index(self, fields: dict[str, JsonValue], event: OcsfEvent | None) -> dict[str, str | None]:
        dumped = event.model_dump(mode="json", by_alias=True) if event is not None else {}
        index: dict[str, str | None] = {}
        for column, fallbacks in INDEX_FALLBACKS.items():
            source = getattr(self.spec, column)
            value = lookup(fields, source) if source else None
            if value in (None, "", []):
                value = next((v for p in fallbacks if (v := lookup(dumped, p)) not in (None, "")), None)
            text = ValueTransformer.text(value)[:MAX_INDEX_VALUE] if value not in (None, "", []) else None
            if column == "error_code" and text is not None and text.strip().lower() in SUCCESS_CODES:
                text = None
            index[column] = text
        return index

    @staticmethod
    def _describe(exc: Exception) -> str:
        if isinstance(exc, ValidationError):
            first = exc.errors(include_input=False, include_url=False)[0]
            where = ".".join(str(p) for p in first["loc"]) or "event"
            prefix = "time: " if where == "time" else ""
            return f"{prefix}{where}: {first['msg']}"[:200]
        return str(exc)[:200]


class SpecCompiler:
    """Checks a ``MappingSpec`` and turns it into a ``CompiledMapping``.

    Every check raises ``SpecSafetyError`` naming the field. The same compiler runs built-in,
    cached, user and LLM specs, so nothing reaches the record path unchecked.
    """

    def __init__(self, checker: PatternChecker | None = None) -> None:
        self.checker = checker or PatternChecker()

    def compile(self, spec: MappingSpec) -> CompiledMapping:
        classes = spec.classes()
        for uid in classes:
            if uid not in CLASSES:
                raise SpecSafetyError(f"class_uid {uid} is not an OCSF class GVA maps to")
        dictionary = AttributeDictionary.for_classes(classes)
        leaves = self._leaf_paths(dictionary)
        for index, rule in enumerate(spec.fields):
            if rule.target not in leaves:
                raise SpecSafetyError(f"fields[{index}].target {rule.target!r} is not an OCSF attribute of this spec")
            if rule.transform == "map" and not rule.value_map:
                raise SpecSafetyError(f"fields[{index}]: transform 'map' needs a value_map")
        for key in spec.constants:
            if key not in leaves:
                raise SpecSafetyError(f"constants key {key!r} is not an OCSF attribute of this spec")
        pattern = None
        if spec.parser.kind == "regex":
            if not spec.parser.pattern:
                raise SpecSafetyError("parser.pattern is required for a regex parser")
            pattern = self.checker.check(spec.parser.pattern, "parser.pattern")
            if not pattern.groupindex:
                raise SpecSafetyError("parser.pattern needs named groups (?P<name>...)")
        elif spec.parser.pattern:
            raise SpecSafetyError("parser.pattern is only used by the regex parser")
        if spec.parser.kind == "quoted_delimited" and not spec.parser.fields:
            raise SpecSafetyError("parser.fields is required for a quoted_delimited parser")
        rule_patterns = [
            self.checker.check(rule.matches, f"class_rules[{i}].matches") if rule.matches is not None else None
            for i, rule in enumerate(spec.class_rules)
        ]
        return CompiledMapping(spec, dictionary, pattern, rule_patterns)

    @staticmethod
    def _leaf_paths(dictionary: AttributeDictionary) -> set[str]:
        """Attribute paths that hold a value, not a whole object."""
        leaves: set[str] = set()
        for entry in dictionary.entries:
            cls = CLASSES[entry.class_uid]
            if is_object_path(cls, entry.path):
                continue
            leaves.add(entry.path)
        return leaves


def is_object_path(model: type[OcsfObject], path: str) -> bool:
    """True when ``path`` names a nested object (``actor.user``) rather than a value."""
    current: Any = model
    for part in path.split("."):
        fields = getattr(current, "model_fields", {})
        info = next((f for name, f in fields.items() if (f.alias or name) == part), None)
        if info is None:
            return False
        current = AttributeDictionary._unwrap(info.annotation)
    return isinstance(current, type) and issubclass(current, OcsfObject)


def lookup(node: Any, path: str) -> Any:
    """Read a dotted path from nested dicts. A key that itself contains dots wins over nesting."""
    if not isinstance(node, dict) or not path:
        return None
    if path in node:
        return node[path]
    parts = path.split(".")
    for cut in range(len(parts) - 1, 0, -1):
        head = ".".join(parts[:cut])
        if head in node:
            found = lookup(node[head], ".".join(parts[cut:]))
            if found is not None:
                return found
    return None


def flatten(node: dict[str, Any], prefix: str = "", depth: int = 0) -> Iterable[tuple[str, JsonValue]]:
    """Yield (dotted key, value) for every leaf, lists kept whole. Depth is capped at 8."""
    for key, value in node.items():
        path = f"{prefix}{key}"
        if isinstance(value, dict) and value and depth < 8:
            yield from flatten(value, f"{path}.", depth + 1)
        else:
            yield path, value


class YamlGuard:
    """Loads YAML from files GVA did not write (Sigma rules, user specs) without the classic traps.

    Anchors and aliases are refused outright (the "billion laughs" alias bomb needs them), the
    text is capped in size and in parser events, and only plain data types come back.
    """

    MAX_BYTES = 1024 * 1024
    MAX_EVENTS = 200_000

    @classmethod
    def check(cls, text: str, where: str) -> None:
        """Raise ``ConfigError`` naming ``where`` when ``text`` is too big or uses aliases."""
        if len(text) > cls.MAX_BYTES:
            raise ConfigError(f"{where}: YAML larger than {cls.MAX_BYTES} bytes")
        # libyaml when present: the pure Python parser takes minutes to reject a long run of "[".
        loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
        try:
            for count, event in enumerate(yaml.parse(text, Loader=loader)):
                if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None):
                    raise ConfigError(f"{where}: YAML anchors and aliases are not allowed")
                if count > cls.MAX_EVENTS:
                    raise ConfigError(f"{where}: YAML document too complex")
        except (yaml.YAMLError, RecursionError) as exc:
            raise ConfigError(f"{where}: not valid YAML ({str(exc)[:120]})") from None

    @classmethod
    def load(cls, text: str, where: str) -> Any:
        cls.check(text, where)
        try:
            return yaml.safe_load(text)
        except (yaml.YAMLError, RecursionError) as exc:
            raise ConfigError(f"{where}: not valid YAML ({str(exc)[:120]})") from None
