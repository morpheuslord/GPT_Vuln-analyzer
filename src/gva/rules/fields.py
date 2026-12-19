"""Field maps, log source entries and virtual fields: how a rule's field names reach stored data.

A rule says ``Image|endswith`` or ``c-ip``; the store keeps masked JSON (``raw``, ``ocsf``) and a few
columns. A *field map* is a data file that names, for each rule field, where to read it. Only four
restricted forms are allowed, never raw SQL, so a map file cannot inject anything:

``raw:<path>``      a JSON path in the masked parsed record, e.g. ``raw:EventData.Image``
``ocsf:<path>``     a JSON path in the OCSF view, e.g. ``ocsf:src_endpoint.ip``
``col:<column>``    a column of the relation being queried, e.g. ``col:principal``
``virtual:<name>``  a computed field GVA defines in this module (:data:`VIRTUAL_FIELDS`)

``logsources.yaml`` maps a rule's ``product/service/category`` to the formats that hold it and the
field map to read it through. ``FieldCatalog`` loads the bundled files plus any the user adds.
"""

from __future__ import annotations

import importlib.resources
import re
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, ClassVar, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from gva.errors import ConfigError
from gva.ingest.mapping import YamlGuard
from gva.ingest.triage import (
    APP_SQL,
    AUTH_SQL,
    DNS_SQL,
    ERROR_TEXT,
    NETWORK_SQL,
    WEB_SQL,
    accepted,
    auth_outcome,
    base_domain,
    denied,
    entropy,
    is_private,
    is_public,
    short_uri,
)
from gva.rules.model import LogSource, RuleSkipped

__all__ = [
    "EVENT_COLUMNS",
    "FAMILY_ROWS",
    "UDFS",
    "VIRTUAL_FIELDS",
    "FieldCatalog",
    "FieldMap",
    "FieldRef",
    "LogSourceEntry",
    "Udf",
    "VirtualField",
    "relation_sql",
]

# Columns of the ``events`` table, and the extra columns each GVA family relation carries.
EVENT_COLUMNS = (
    "record_id", "object_uri", "format", "class_uid", "time", "principal", "operation",
    "service", "src_ip", "region", "error_code", "raw", "ocsf", "line",
)  # fmt: skip
FAMILY_COLUMNS: dict[str, tuple[str, ...]] = {
    "network": ("record_id", "time", "format", "src", "dst", "dport", "action", "state", "bytes"),
    "web": ("record_id", "time", "format", "src", "code", "path", "target", "ua", "host", "method"),
    "dns": ("record_id", "time", "format", "src", "query", "rcode"),
    "auth": (
        "record_id", "time", "format", "class_uid", "principal", "src_ip", "operation", "error_code",
        "status", "status_id", "message",
    ),
    "app": ("record_id", "time", "format", "object_uri", "severity_id", "message", "log_name"),
}  # fmt: skip
ALL_COLUMNS = frozenset(EVENT_COLUMNS) | {column for columns in FAMILY_COLUMNS.values() for column in columns}

# How many records a family relation reads by default, the same cap the triage rules used.
FAMILY_ROWS = 2_000_000

Unmapped = Literal["none", "raw", "eventdata"]


def relation_sql(family: str, rows: int = FAMILY_ROWS) -> str:
    """The relation a rule reads: the events table, or a triage family query cut to ``rows`` records.

    Only these fixed queries are ever formatted in (no rule text), so S608 does not apply.
    """

    def cut(sql: str) -> str:
        return sql.replace("LIMIT ?", f"LIMIT {int(rows)}").strip()

    if family == "network":
        return f"SELECT * FROM ({cut(NETWORK_SQL)}) AS fam"  # noqa: S608  # nosec B608
    if family == "web":
        # The family query has no request method column; the join adds it from the OCSF view.
        return (
            f"SELECT fam.*, json_extract_string(e.ocsf, '$.http_request.http_method') AS method "  # noqa: S608  # nosec B608
            f"FROM ({cut(WEB_SQL)}) AS fam LEFT JOIN events e USING (record_id)"
        )
    if family == "dns":
        return f"SELECT * FROM ({cut(DNS_SQL)}) AS fam"  # noqa: S608  # nosec B608
    if family == "auth":
        # Only records that read as a sign-in stay (the same test the triage rules used).
        return (
            f"SELECT * FROM ({cut(AUTH_SQL)}) AS fam WHERE gva_auth_outcome(class_uid, principal, src_ip, "  # noqa: S608  # nosec B608
            f"operation, status, status_id, format, error_code, message) IS NOT NULL"
        )
    if family == "app":
        return f"SELECT * FROM ({cut(APP_SQL)}) AS fam"  # noqa: S608  # nosec B608
    return "SELECT * FROM events"


# -- Python functions the SQL may call -------------------------------------------------------


class Udf(BaseModel):
    """A Python function registered on the read-only connection under a fixed name."""

    model_config = ConfigDict(arbitrary_types_allowed=True, frozen=True)

    name: str
    function: Callable[..., Any]
    params: tuple[str, ...]
    returns: str
    # Pass NULLs to the function instead of answering NULL without calling it.
    special_nulls: bool = False


def _auth_part(index: int) -> Callable[..., str | None]:
    def call(class_uid, principal, src_ip, operation, status, status_id, fmt, error_code, message):  # type: ignore[no-untyped-def]
        row = {
            "class_uid": class_uid, "principal": principal, "src_ip": src_ip, "operation": operation,
            "status": status, "status_id": status_id, "format": fmt, "error_code": error_code, "message": message,
        }  # fmt: skip
        found = auth_outcome(row)
        return None if found is None else found[index]

    return call


def _labels(name: str | None) -> list[str]:
    """The sub-domain labels of a query name: everything left of the registered domain."""
    return (name or "").rstrip(".").split(".")[:-2]


def _url_decode(text: str | None) -> str | None:
    from urllib.parse import unquote_plus

    return None if text is None else unquote_plus(unquote_plus(text[:8192]))


_AUTH_PARAMS = ("INTEGER", "VARCHAR", "VARCHAR", "VARCHAR", "VARCHAR", "INTEGER", "VARCHAR", "VARCHAR", "VARCHAR")
UDFS: tuple[Udf, ...] = (
    Udf(name="gva_auth_outcome", function=_auth_part(0), params=_AUTH_PARAMS, returns="VARCHAR", special_nulls=True),
    Udf(name="gva_auth_user", function=_auth_part(1), params=_AUTH_PARAMS, returns="VARCHAR", special_nulls=True),
    Udf(name="gva_auth_ip", function=_auth_part(2), params=_AUTH_PARAMS, returns="VARCHAR", special_nulls=True),
    Udf(name="gva_denied", function=lambda a, s: denied(a, s), params=("VARCHAR", "VARCHAR"), returns="BOOLEAN",
        special_nulls=True),
    Udf(name="gva_accepted", function=lambda a: accepted(a), params=("VARCHAR",), returns="BOOLEAN",
        special_nulls=True),
    Udf(name="gva_is_public", function=lambda ip: is_public(ip), params=("VARCHAR",), returns="BOOLEAN",
        special_nulls=True),
    Udf(name="gva_is_private", function=lambda ip: is_private(ip), params=("VARCHAR",), returns="BOOLEAN",
        special_nulls=True),
    Udf(name="gva_url_decode", function=_url_decode, params=("VARCHAR",), returns="VARCHAR"),
    Udf(name="gva_base_domain", function=lambda n: base_domain(n), params=("VARCHAR",), returns="VARCHAR"),
    Udf(name="gva_label_entropy", function=lambda n: max((entropy(x.lower()) for x in _labels(n)), default=0.0),
        params=("VARCHAR",), returns="DOUBLE"),
    Udf(name="gva_longest_label", function=lambda n: max((len(x) for x in _labels(n)), default=0),
        params=("VARCHAR",), returns="INTEGER"),
    Udf(name="gva_label_count", function=lambda n: len([x for x in (n or "").rstrip(".").split(".") if x]),
        params=("VARCHAR",), returns="INTEGER"),
    Udf(name="gva_is_error",
        function=lambda sev, msg: (sev or 0) >= 4 or bool(ERROR_TEXT.search((msg or "")[:2048])),
        params=("INTEGER", "VARCHAR"), returns="BOOLEAN", special_nulls=True),
    Udf(name="gva_short_uri", function=lambda uri: short_uri(uri), params=("VARCHAR",), returns="VARCHAR",
        special_nulls=True),
)  # fmt: skip


# -- virtual fields --------------------------------------------------------------------------


class VirtualField(BaseModel):
    """A field GVA computes. ``sql`` reads the columns of its relation and may call the UDFs above."""

    model_config = ConfigDict(frozen=True)

    name: str
    relation: Literal["events", "family"]
    sql: str
    description: str


_PATH = "json_extract_string(ocsf, '$.http_request.url.path')"
_EVENT_AUTH = (
    "class_uid, principal, src_ip, operation, json_extract_string(ocsf, '$.status'), "
    "TRY_CAST(json_extract_string(ocsf, '$.status_id') AS INTEGER), format, error_code, "
    "coalesce(json_extract_string(ocsf, '$.message'), line)"
)
_FAMILY_AUTH = "class_uid, principal, src_ip, operation, status, status_id, format, error_code, message"
_WIN_IMAGE = (
    'coalesce(json_extract_string(raw, \'$."EventData"."Image"\'), '
    'json_extract_string(raw, \'$."EventData"."NewProcessName"\'))'
)
# A file name: everything after the last slash or backslash (SQL literals take no escapes).
_BASENAME = r"[^\\/]+$"
_FAMILY_VIRTUALS = (
    ("denied", "CAST(gva_denied(action, state) AS VARCHAR)", "the flow was refused (reject, deny, drop...)"),
    ("accepted", "CAST(gva_accepted(action) AS VARCHAR)", "the flow was allowed"),
    ("src_is_public", "CAST(gva_is_public(src) AS VARCHAR)", "the source address is a public IP"),
    ("dst_is_public", "CAST(gva_is_public(dst) AS VARCHAR)", "the destination address is a public IP"),
    ("src_is_private", "CAST(gva_is_private(src) AS VARCHAR)", "the source address is a private IP"),
    ("web_target", "gva_url_decode(target)", "request path and query, URL-decoded twice"),
    ("dns_base_domain", "gva_base_domain(query)", "the last two labels of the queried name"),
    ("dns_label_entropy", "gva_label_entropy(query)", "highest entropy among the sub-domain labels"),
    ("dns_longest_label", "gva_longest_label(query)", "length of the longest sub-domain label"),
    ("dns_label_count", "gva_label_count(query)", "number of labels in the queried name"),
    (
        "auth_outcome",
        f"CASE gva_auth_outcome({_FAMILY_AUTH}) WHEN 'fail' THEN 'failure' WHEN 'success' THEN 'success' END",
        "failure or success of a sign-in record",
    ),
    ("auth_user", f"gva_auth_user({_FAMILY_AUTH})", "the user a sign-in record names"),
    ("auth_ip", f"gva_auth_ip({_FAMILY_AUTH})", "the source address a sign-in record names"),
    (
        "auth_actor",
        f"coalesce(nullif(gva_auth_ip({_FAMILY_AUTH}), ''), 'user ' || nullif(gva_auth_user({_FAMILY_AUTH}), ''))",
        "the source address of a sign-in record, else 'user <name>'",
    ),
    ("web_host", "coalesce(nullif(host, ''), format)", "the host a request went to, else the log format"),
    ("app_source", "coalesce(log_name, gva_short_uri(object_uri))", "the log name, else the file name"),
    ("app_is_error", "CAST(gva_is_error(severity_id, message) AS VARCHAR)", "severity error or worse, or error text"),
    ("app_severity", "coalesce(severity_id, 0)", "OCSF severity id, 0 when unknown"),
)
_EVENT_VIRTUALS = (
    (
        "url_target",
        f"gva_url_decode(concat_ws('?', coalesce(json_extract_string(ocsf, '$.http_request.url.url_string'), "
        f"{_PATH}), json_extract_string(ocsf, '$.http_request.url.query_string')))",
        "request path and query, URL-decoded twice (Sigma cs-uri-decoded)",
    ),
    (
        "url_original",
        f"concat_ws('?', coalesce(json_extract_string(ocsf, '$.http_request.url.url_string'), {_PATH}), "
        "json_extract_string(ocsf, '$.http_request.url.query_string'))",
        "request path and query as logged",
    ),
    ("uri_stem", f"split_part({_PATH}, '?', 1)", "request path without the query"),
    (
        "uri_query",
        f"coalesce(json_extract_string(ocsf, '$.http_request.url.query_string'), "
        f"CASE WHEN strpos({_PATH}, '?') > 0 THEN substr({_PATH}, strpos({_PATH}, '?') + 1) END)",
        "query string of the request",
    ),
    (
        "event_outcome",
        "CASE WHEN error_code IS NOT NULL THEN 'failure' ELSE 'success' END",
        "failure when the record carries an error code",
    ),
    ("win_image", _WIN_IMAGE, "process image path (Sysmon Image or Security NewProcessName)"),
    (
        "win_parent_image",
        'coalesce(json_extract_string(raw, \'$."EventData"."ParentImage"\'), '
        'json_extract_string(raw, \'$."EventData"."ParentProcessName"\'))',
        "parent process image path",
    ),
    ("process_name", f"regexp_extract({_WIN_IMAGE}, '{_BASENAME}')", "file name of the process image"),
    ("login_user", f"gva_auth_user({_EVENT_AUTH})", "the user a sign-in record names"),
    (
        "src_address",
        f"coalesce(json_extract_string(ocsf, '$.src_endpoint.ip'), src_ip, gva_auth_ip({_EVENT_AUTH}))",
        "the source IP of the record, from the OCSF view, the column or a sign-in line",
    ),
)
VIRTUAL_FIELDS: dict[str, VirtualField] = {
    name: VirtualField(name=name, relation=relation, sql=sql, description=text)
    for relation, items in (("family", _FAMILY_VIRTUALS), ("events", _EVENT_VIRTUALS))
    for name, sql, text in items
}


# -- field references and maps ---------------------------------------------------------------


class FieldRef(BaseModel):
    """One place to read a field from: ``raw:a.b``, ``ocsf:a.b``, ``col:name`` or ``virtual:name``."""

    model_config = ConfigDict(frozen=True)

    kind: Literal["raw", "ocsf", "col", "virtual"]
    path: str

    PATH_CHARS: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_.@:$\- ]{1,200}$")
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[a-z_][a-z0-9_]{0,63}$")

    @classmethod
    def parse(cls, text: str) -> FieldRef:
        kind, sep, path = str(text).partition(":")
        if not sep:
            raise ValueError(f"field reference {str(text)[:60]!r} must start with raw:, ocsf:, col: or virtual:")
        return cls(kind=kind, path=path)

    @model_validator(mode="after")
    def _check(self) -> FieldRef:
        if self.kind in ("col", "virtual"):
            if not self.NAME.fullmatch(self.path):
                raise ValueError(f"{self.kind} name {self.path[:60]!r} is not a plain name")
            if self.kind == "col" and self.path not in ALL_COLUMNS:
                raise ValueError(f"unknown column {self.path!r}")
            if self.kind == "virtual" and self.path not in VIRTUAL_FIELDS:
                raise ValueError(f"unknown virtual field {self.path!r}")
            return self
        if not self.PATH_CHARS.fullmatch(self.path) or any(not part for part in self.path.split(".")):
            raise ValueError(f"path {self.path[:60]!r} has characters or empty parts GVA does not accept")
        return self

    def sql(self) -> str:
        if self.kind == "col":
            return self.path
        if self.kind == "virtual":
            return f"({VIRTUAL_FIELDS[self.path].sql})"
        json_path = "$." + ".".join(f'"{part}"' for part in self.path.split("."))
        return f"json_extract_string({self.kind}, '{json_path}')"


class FieldMap(BaseModel):
    """Rule field name -> where to read it, plus what to do with names the map does not list."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")
    fields: dict[str, FieldRef] = Field(default_factory=dict)
    # Field-name prefix -> raw path prefix (``data.protoPayload.`` -> ``protoPayload.``).
    prefixes: dict[str, str] = Field(default_factory=dict)
    # "raw": an unlisted field reads the raw JSON key of the same name; "eventdata": raw ``EventData.<name>``.
    unmapped: Unmapped = "none"

    @field_validator("fields", mode="before")
    @classmethod
    def _parse_refs(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            raise ValueError("fields must be a mapping of field name to reference")
        return {str(key): FieldRef.parse(ref) if isinstance(ref, str) else ref for key, ref in value.items()}

    def reference(self, field: str, unmapped: Unmapped = "none") -> FieldRef | None:
        """The reference for ``field``, or None when this map (and the pass-through rule) does not know it."""
        if field in self.fields:
            return self.fields[field]
        for prefix, target in self.prefixes.items():
            if field.startswith(prefix):
                return FieldRef.parse("raw:" + target + field[len(prefix) :])
        mode = unmapped if unmapped != "none" else self.unmapped
        if mode == "raw":
            return FieldRef.parse("raw:" + field)
        if mode == "eventdata":
            return FieldRef.parse("raw:EventData." + field)
        return None


class LogSourceEntry(BaseModel):
    """Which formats hold a Sigma log source, and how to read its fields."""

    model_config = ConfigDict(extra="forbid")

    product: str | None = None
    service: str | None = None
    category: str | None = None
    # Formats that can hold it (empty: any). Informative for the gva families, which select by OCSF class.
    formats: list[str] = Field(default_factory=list)
    fieldmap: str
    # Narrowing filters: OCSF class ids, and ``operation`` values (Windows event ids).
    classes: list[int] = Field(default_factory=list)
    operations: list[str] = Field(default_factory=list)
    # One of the five GVA families: the rule reads that family's relation instead of the events table.
    family: str | None = None
    # What to do with fields the map does not list.
    unmapped: Unmapped = "none"
    # Default subject fields (through the map) when a rule names none; empty means principal, then source IP.
    subject: list[str] = Field(default_factory=list)

    @field_validator("formats")
    @classmethod
    def _formats(cls, values: list[str]) -> list[str]:
        if any(not re.fullmatch(r"[a-z0-9_]{1,40}", str(v)) for v in values):
            raise ValueError("format names may only hold lower case letters, digits and underscores")
        return [str(v) for v in values]

    @field_validator("operations")
    @classmethod
    def _operations(cls, values: list[str]) -> list[str]:
        if any(not re.fullmatch(r"[A-Za-z0-9_.\-]{1,40}", str(v)) for v in values):
            raise ValueError("operations may only hold plain event ids")
        return [str(v) for v in values]

    @field_validator("family")
    @classmethod
    def _family(cls, value: str | None) -> str | None:
        if value is not None and value not in FAMILY_COLUMNS:
            raise ValueError(f"unknown family {value!r}")
        return value

    def specificity(self) -> int:
        return sum(part is not None for part in (self.product, self.service, self.category))

    def fits(self, source: LogSource) -> bool:
        """A key the entry names must equal the rule's; a key the entry leaves out matches anything."""
        for mine, theirs in ((self.product, source.product), (self.service, source.service),
                             (self.category, source.category)):  # fmt: skip
            if mine is not None and (theirs is None or mine.lower() != theirs.lower()):
                return False
        return True


class FieldCatalog:
    """The bundled field maps and log sources, plus any a user adds in their rules folder."""

    MAX_FILES = 200

    def __init__(self, maps: dict[str, FieldMap], entries: list[LogSourceEntry]) -> None:
        self.maps = maps
        self.entries = entries

    @classmethod
    def load(cls, extra_dirs: Iterable[Path] = ()) -> FieldCatalog:
        """Bundled data first; each extra directory may hold ``fieldmaps/*.yaml`` and ``logsources.yaml``."""
        root = importlib.resources.files("gva.data.rules")
        maps: dict[str, FieldMap] = {}
        entries: list[LogSourceEntry] = []
        bundled = root / "fieldmaps"
        for item in sorted(bundled.iterdir(), key=lambda p: p.name):
            if item.name.endswith(".yaml"):
                cls._add_map(maps, item.read_text(encoding="utf-8"), f"bundled:{item.name}")
        entries += cls._parse_entries((root / "logsources.yaml").read_text(encoding="utf-8"), "bundled:logsources")
        for directory in extra_dirs:
            user_entries: list[LogSourceEntry] = []
            maps_dir = Path(directory) / "fieldmaps"
            if maps_dir.is_dir():
                files = sorted(p for p in maps_dir.glob("*.yaml") if p.is_file() and not p.is_symlink())
                for path in files[: cls.MAX_FILES]:
                    cls._add_map(maps, cls._read(path), path.name)
            sources = Path(directory) / "logsources.yaml"
            if sources.is_file() and not sources.is_symlink():
                user_entries = cls._parse_entries(cls._read(sources), sources.name)
            # The user's entries go first so they win ties with a bundled entry of the same specificity.
            entries = user_entries + entries
        return cls(maps, entries)

    @staticmethod
    def _read(path: Path) -> str:
        if path.stat().st_size > YamlGuard.MAX_BYTES:
            raise ConfigError(f"{path.name} is too large")
        return path.read_text(encoding="utf-8", errors="replace")

    @staticmethod
    def _load_yaml(text: str, where: str) -> Any:
        YamlGuard.check(text, where)
        try:
            return yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ConfigError(f"{where} is not valid YAML: {str(exc)[:120]}") from None

    @classmethod
    def _add_map(cls, maps: dict[str, FieldMap], text: str, where: str) -> None:
        data = cls._load_yaml(text, where)
        try:
            loaded = FieldMap.model_validate(data)
        except ValidationError as exc:
            raise ConfigError(f"{where} is not a valid field map: {exc.errors()[0]['msg'][:160]}") from None
        known = maps.get(loaded.name)
        if known is not None:
            # A map with a name we already hold adds to it; its own entries win.
            loaded = loaded.model_copy(
                update={
                    "fields": {**known.fields, **loaded.fields},
                    "prefixes": {**known.prefixes, **loaded.prefixes},
                    "unmapped": loaded.unmapped if loaded.unmapped != "none" else known.unmapped,
                }
            )
        maps[loaded.name] = loaded

    @classmethod
    def _parse_entries(cls, text: str, where: str) -> list[LogSourceEntry]:
        data = cls._load_yaml(text, where)
        items = data.get("logsources") if isinstance(data, dict) else None
        if not isinstance(items, list):
            raise ConfigError(f"{where} needs a top-level 'logsources' list")
        try:
            return [LogSourceEntry.model_validate(item) for item in items]
        except ValidationError as exc:
            raise ConfigError(f"{where} has an invalid entry: {exc.errors()[0]['msg'][:160]}") from None

    def resolve(self, logsource: LogSource) -> LogSourceEntry | None:
        """The most specific entry that fits ``logsource``; the first listed wins a tie."""
        best: LogSourceEntry | None = None
        for entry in self.entries:
            if entry.fits(logsource) and (best is None or entry.specificity() > best.specificity()):
                best = entry
        return best

    def reference(self, fieldmap: str, field: str, unmapped: Unmapped = "none") -> FieldRef:
        loaded = self.maps.get(fieldmap)
        if loaded is None:
            raise RuleSkipped("map", f"unknown field map {fieldmap[:60]}")
        try:
            ref = loaded.reference(field, unmapped)
        except ValueError:
            raise RuleSkipped("map", f"field name {field[:60]} has characters GVA does not accept") from None
        if ref is None:
            raise RuleSkipped("map", f"unmapped field {field[:80]}")
        return ref

    def sql(self, fieldmap: str, field: str, unmapped: Unmapped = "none") -> str:
        """The SQL expression for ``field`` through ``fieldmap``; raises ``RuleSkipped`` when it is unmapped."""
        return self.reference(fieldmap, field, unmapped).sql()
