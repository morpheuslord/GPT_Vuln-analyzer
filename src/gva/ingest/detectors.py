"""Deterministic detections over the event store: Sigma rules and a few stateful checks.

Sigma rules are converted to SQL by ``DuckDbSigmaBackend``, a small pySigma backend that
reads fields out of each record's masked JSON. Every literal it writes is escaped and every
field path is checked, so a rule file cannot inject SQL. Rules run on the store's read-only
connection.

The stateful detectors look across records: bursts of access-denied errors, logging that was
switched off and not switched back on, and principals, regions or write operations a source
has never shown before.
"""

from __future__ import annotations

import importlib.resources
import re
from abc import ABC, abstractmethod
from collections import defaultdict
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar, Literal

from pydantic import BaseModel, Field

from gva.core.evidence import Severity
from gva.errors import ConfigError
from gva.ingest.mapping import YamlGuard
from gva.ingest.store import ERROR_CODES, BaselineStore, EventStore

__all__ = [
    "Detector",
    "DetectorHit",
    "DuckDbSigmaBackend",
    "ErrorBurstDetector",
    "FirstSeenDetector",
    "LoggingGapDetector",
    "SigmaDetector",
]

MAX_RECORD_IDS = 20
_ATTACK = re.compile(r"^t\d{4}(?:\.\d{3})?$")


class DetectorHit(BaseModel):
    """One detection: a rule matched records for one subject."""

    rule_id: str
    # "gva", "sigma", or the id of the rule source the rule came from (e.g. "sigmahq").
    rule_source: str
    rule_version: str = "1"
    # Credit for rules GVA did not write: shown wherever the match is shown (DRL-1.1 asks for it).
    rule_author: str = ""
    rule_license: str = ""
    rule_pack: str = ""
    rule_format: str = ""
    title: str
    description: str = ""
    severity: Severity
    subject: str
    record_ids: list[str] = Field(default_factory=list, max_length=MAX_RECORD_IDS)
    total_records: int = 0
    attack: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    exact: bool = True


class Detector(ABC):
    """A detection over the read-only event store."""

    name: ClassVar[str]

    def __init__(self) -> None:
        self.warnings: list[str] = []

    @abstractmethod
    def run(self, store: EventStore) -> list[DetectorHit]:
        """Return this detector's hits. Never writes to ``store``."""

    @staticmethod
    def subject(principal: str | None, src_ip: str | None) -> str:
        return principal or src_ip or "(unknown)"


# -- Sigma ---------------------------------------------------------------------------------


def _sigma() -> Any:
    """pySigma's backend base class, imported lazily (it is part of the ``ingest`` extra)."""
    from sigma.conversion.base import TextQueryBackend

    return TextQueryBackend


def _build_backend_class() -> type:
    from sigma.conditions import ConditionAND, ConditionNOT, ConditionOR
    from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaValueError
    from sigma.types import (
        CompareOperators,
        SigmaBool,
        SigmaCIDRExpression,
        SigmaCompareExpression,
        SigmaFieldReference,
        SigmaNumber,
        SigmaRegularExpression,
        SigmaRegularExpressionFlag,
        SigmaString,
        SpecialChars,
    )

    base = _sigma()

    class DuckDbSigmaBackend(base):  # type: ignore[misc, valid-type]
        """Turns a Sigma detection into a DuckDB ``WHERE`` clause over ``events.raw``.

        Strings compare case-insensitively with ``ILIKE`` (Sigma's default), ``|cased`` uses
        ``LIKE``, ``|re`` uses RE2 (linear time, so a hostile regex cannot hang the query),
        ``|cidr`` becomes prefix matches, keywords search the whole record. Each comparison is
        wrapped in ``COALESCE(..., FALSE)`` so a missing field never turns ``NOT`` into NULL.
        """

        name = "GVA DuckDB"
        formats: ClassVar[dict[str, str]] = {"default": "DuckDB WHERE clause over the GVA events table"}
        requires_pipeline = False
        precedence = (ConditionNOT, ConditionAND, ConditionOR)
        group_expression = "({expr})"
        token_separator = " "  # noqa: S105 - a pySigma grammar token, not a password
        or_token = "OR"  # noqa: S105 - a pySigma grammar token, not a password
        and_token = "AND"  # noqa: S105 - a pySigma grammar token, not a password
        not_token = "NOT"  # noqa: S105 - a pySigma grammar token, not a password
        eq_token = " = "  # noqa: S105 - a pySigma grammar token, not a password
        _FIELD_PART = re.compile(r"^[A-Za-z0-9_@:$\- ]{1,128}$")

        # Field and value rendering ---------------------------------------------------

        # The rule compiler sets this to read fields through a field map; None keeps the plain raw JSON path.
        field_resolver: Callable[[str], str] | None = None

        def escape_and_quote_field(self, field_name: str) -> str:
            if self.field_resolver is not None:
                return self.field_resolver(field_name)
            parts = field_name.split(".")
            if not field_name or any(not self._FIELD_PART.match(part) for part in parts):
                raise SigmaValueError(f"field name {field_name[:80]!r} has characters GVA does not accept")
            path = "$." + ".".join(f'"{part}"' for part in parts)
            return f"json_extract_string(raw, '{path}')"

        @staticmethod
        def literal(text: str) -> str:
            if "\x00" in text:
                raise SigmaValueError("NUL characters are not allowed in rule values")
            return "'" + text.replace("'", "''") + "'"

        def like_pattern(self, value: Any) -> str:
            if not isinstance(value, SigmaString):
                raise SigmaFeatureNotSupportedByBackendError("expected a string value")
            out: list[str] = []
            for part in value.s:
                if isinstance(part, str):
                    out.append(part.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_"))
                elif part is SpecialChars.WILDCARD_MULTI:
                    out.append("%")
                elif part is SpecialChars.WILDCARD_SINGLE:
                    out.append("_")
                else:
                    raise SigmaFeatureNotSupportedByBackendError("placeholders are not supported")
            return self.literal("".join(out))

        def _match(self, target: str, value: Any, function: str) -> str:
            return f"COALESCE({function}({target}, {self.like_pattern(value)}, '\\'), FALSE)"

        # Field conditions ----------------------------------------------------------

        def convert_condition_field_eq_val_str(self, cond: Any, state: Any) -> str:
            return self._match(self.escape_and_quote_field(cond.field), cond.value, "ilike_escape")

        def convert_condition_field_eq_val_str_case_sensitive(self, cond: Any, state: Any) -> str:
            return self._match(self.escape_and_quote_field(cond.field), cond.value, "like_escape")

        def convert_condition_field_eq_val_num(self, cond: Any, state: Any) -> str:
            if not isinstance(cond.value, SigmaNumber):
                raise SigmaFeatureNotSupportedByBackendError("expected a number")
            number = float(cond.value.number)
            field = self.escape_and_quote_field(cond.field)
            return f"COALESCE(TRY_CAST({field} AS DOUBLE) = {number!r}, FALSE)"

        def convert_condition_field_eq_val_bool(self, cond: Any, state: Any) -> str:
            if not isinstance(cond.value, SigmaBool):
                raise SigmaFeatureNotSupportedByBackendError("expected a boolean")
            wanted = "true" if cond.value.boolean else "false"
            return f"COALESCE(lower({self.escape_and_quote_field(cond.field)}) = '{wanted}', FALSE)"

        def _regex(self, value: Any) -> str:
            if not isinstance(value, SigmaRegularExpression):
                raise SigmaFeatureNotSupportedByBackendError("expected a regular expression")
            flags = {
                SigmaRegularExpressionFlag.IGNORECASE: "i",
                SigmaRegularExpressionFlag.MULTILINE: "m",
                SigmaRegularExpressionFlag.DOTALL: "s",
            }
            prefix = "".join(flags[f] for f in sorted(value.flags, key=lambda f: f.name))
            pattern = (f"(?{prefix})" if prefix else "") + value.to_plain()
            if len(pattern) > 4000:
                raise SigmaValueError("regular expression longer than 4000 characters")
            return self.literal(pattern)

        def convert_condition_field_eq_val_re(self, cond: Any, state: Any) -> str:
            field = self.escape_and_quote_field(cond.field)
            return f"COALESCE(regexp_matches({field}, {self._regex(cond.value)}), FALSE)"

        def convert_condition_field_eq_val_cidr(self, cond: Any, state: Any) -> str:
            if not isinstance(cond.value, SigmaCIDRExpression):
                raise SigmaFeatureNotSupportedByBackendError("expected a CIDR range")
            field = self.escape_and_quote_field(cond.field)
            patterns = cond.value.expand(wildcard="*")
            if len(patterns) > 256:
                raise SigmaFeatureNotSupportedByBackendError("CIDR range expands to too many prefixes")
            parts = [self._match(field, SigmaString(pattern), "like_escape") for pattern in patterns]
            return "(" + " OR ".join(parts) + ")"

        def convert_condition_field_compare_op_val(self, cond: Any, state: Any) -> str:
            if not isinstance(cond.value, SigmaCompareExpression):
                raise SigmaFeatureNotSupportedByBackendError("expected a comparison")
            operators = {
                CompareOperators.LT: "<",
                CompareOperators.LTE: "<=",
                CompareOperators.GT: ">",
                CompareOperators.GTE: ">=",
                CompareOperators.NEQ: "<>",
            }
            number = float(cond.value.number.number)
            field = self.escape_and_quote_field(cond.field)
            return f"COALESCE(TRY_CAST({field} AS DOUBLE) {operators[cond.value.op]} {number!r}, FALSE)"

        def convert_condition_field_eq_field(self, cond: Any, state: Any) -> str:
            if not isinstance(cond.value, SigmaFieldReference):
                raise SigmaFeatureNotSupportedByBackendError("expected a field reference")
            if cond.value.starts_with or cond.value.ends_with:
                raise SigmaFeatureNotSupportedByBackendError("partial field references are not supported")
            left = self.escape_and_quote_field(cond.field)
            right = self.escape_and_quote_field(cond.value.field)
            if cond.value.cased:
                return f"COALESCE({left} = {right}, FALSE)"
            return f"COALESCE(lower({left}) = lower({right}), FALSE)"

        def convert_condition_field_eq_val_null(self, cond: Any, state: Any) -> str:
            return f"({self.escape_and_quote_field(cond.field)} IS NULL)"

        def convert_condition_field_exists(self, cond: Any, state: Any) -> str:
            return f"({self.escape_and_quote_field(cond.field)} IS NOT NULL)"

        def convert_condition_field_not_exists(self, cond: Any, state: Any) -> str:
            return f"({self.escape_and_quote_field(cond.field)} IS NULL)"

        def convert_condition_field_eq_val_timestamp_part(self, cond: Any, state: Any) -> str:
            raise SigmaFeatureNotSupportedByBackendError("timestamp part modifiers are not supported")

        def convert_condition_field_eq_query_expr(self, cond: Any, state: Any) -> str:
            raise SigmaFeatureNotSupportedByBackendError("query expressions are not supported")

        # Keywords (values with no field) ------------------------------------------------

        def convert_condition_val_str(self, cond: Any, state: Any) -> str:
            value = cond.value
            if not isinstance(value, SigmaString):
                raise SigmaFeatureNotSupportedByBackendError("expected a string keyword")
            if not value.startswith(SpecialChars.WILDCARD_MULTI):
                value = SpecialChars.WILDCARD_MULTI + value
            if not value.endswith(SpecialChars.WILDCARD_MULTI):
                value = value + SpecialChars.WILDCARD_MULTI
            return self._match("CAST(raw AS VARCHAR)", value, "ilike_escape")

        def convert_condition_val_num(self, cond: Any, state: Any) -> str:
            keyword = SigmaString(f"*{cond.value.number}*")
            return self._match("CAST(raw AS VARCHAR)", keyword, "ilike_escape")

        def convert_condition_val_re(self, cond: Any, state: Any) -> str:
            return f"COALESCE(regexp_matches(CAST(raw AS VARCHAR), {self._regex(cond.value)}), FALSE)"

        def convert_condition_query_expr(self, cond: Any, state: Any) -> str:
            raise SigmaFeatureNotSupportedByBackendError("query expressions are not supported")

    return DuckDbSigmaBackend


_BACKEND: type | None = None

# Declared for readers and type checkers; the class itself comes from ``__getattr__`` below.
DuckDbSigmaBackend: type


def __getattr__(name: str) -> Any:
    # ``DuckDbSigmaBackend`` is built on first use so importing this module never needs pySigma.
    if name == "DuckDbSigmaBackend":
        return backend_class()
    raise AttributeError(name)


def backend_class() -> type:
    global _BACKEND
    if _BACKEND is None:
        _BACKEND = _build_backend_class()
    return _BACKEND


class _LoadedRule(BaseModel):
    rule_id: str
    version: str
    title: str
    description: str
    severity: Severity
    formats: list[str]
    where: str
    attack: list[str]
    references: list[str]


class SigmaDetector(Detector):
    """Runs Sigma rules (bundled plus ``rule_dirs``) over the store.

    Rules whose log source GVA does not store, correlation rules, rules with errors and rules
    the backend cannot convert are skipped, each with a reason in ``skipped``.
    """

    name = "sigma"
    LOGSOURCES: ClassVar[dict[tuple[str, str], list[str]]] = {
        ("aws", "cloudtrail"): ["cloudtrail"],
        ("azure", "activitylogs"): ["azure_activity"],
        ("azure", "signinlogs"): ["entra_signin"],
        ("gcp", "gcp.audit"): ["gcp_audit"],
    }
    GCP_FIELDS: ClassVar[dict[str, str]] = {
        "gcp.audit.method_name": "protoPayload.methodName",
        "gcp.audit.service_name": "protoPayload.serviceName",
        "gcp.audit.principal_email": "protoPayload.authenticationInfo.principalEmail",
        "gcp.audit.caller_ip": "protoPayload.requestMetadata.callerIp",
    }
    LEVELS: ClassVar[dict[str, Severity]] = {
        "informational": Severity.INFO,
        "low": Severity.LOW,
        "medium": Severity.MEDIUM,
        "high": Severity.HIGH,
        "critical": Severity.CRITICAL,
    }
    MAX_FILES = 2000
    MAX_ROWS = 10_000

    def __init__(self, rule_dirs: list[Path] | None = None, include_bundled: bool = True) -> None:
        super().__init__()
        self.skipped: dict[str, str] = {}
        self.rules: list[_LoadedRule] = []
        for directory in rule_dirs or []:
            if not directory.is_dir():
                raise ConfigError(f"Sigma rule directory {directory} does not exist")
        self._backend = self._make_backend()
        if include_bundled:
            bundled = importlib.resources.files("gva.data.rules") / "gva" / "sigma"
            for child in sorted(self._walk_resources(bundled), key=lambda item: item[0]):
                self._load_text(child[1], f"bundled:{child[0]}")
        for directory in rule_dirs or []:
            files = sorted(p for p in directory.rglob("*") if p.suffix.lower() in {".yml", ".yaml"} and p.is_file())
            for count, path in enumerate(files):
                if count >= self.MAX_FILES:
                    self.warnings.append(f"read only the first {self.MAX_FILES} rule files in {directory.name}")
                    break
                if path.is_symlink():
                    self.skipped[path.name] = "symbolic links are not followed"
                    continue
                if path.stat().st_size > YamlGuard.MAX_BYTES:
                    self.skipped[path.name] = "rule file too large"
                    continue
                self._load_text(path.read_text(encoding="utf-8", errors="replace"), path.name)

    @property
    def rules_loaded(self) -> int:
        return len(self.rules)

    def _make_backend(self) -> Any:
        from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
        from sigma.processing.transformations import FieldMappingTransformation, FieldPrefixMappingTransformation

        # pySigma's mapping type also allows a None key, so the copy is typed to match it.
        gcp_fields: dict[str | None, str | list[str]] = {name: field for name, field in self.GCP_FIELDS.items()}
        pipeline = ProcessingPipeline(
            name="GVA field names",
            items=[
                ProcessingItem(transformation=FieldMappingTransformation(gcp_fields), identifier="gcp"),
                ProcessingItem(
                    transformation=FieldPrefixMappingTransformation({"data.protoPayload.": "protoPayload."}),
                    identifier="gcp_prefix",
                ),
            ],
        )
        return backend_class()(processing_pipeline=pipeline)

    @staticmethod
    def _walk_resources(root: Any, prefix: str = "") -> list[tuple[str, str]]:
        found: list[tuple[str, str]] = []
        for item in root.iterdir():
            name = f"{prefix}{item.name}"
            if item.is_dir():
                found.extend(SigmaDetector._walk_resources(item, name + "/"))
            elif item.name.endswith((".yml", ".yaml")):
                found.append((name, item.read_text(encoding="utf-8")))
        return found

    def _load_text(self, text: str, where: str) -> None:
        from sigma.collection import SigmaCollection
        from sigma.correlations import SigmaCorrelationRule
        from sigma.exceptions import SigmaError

        try:
            YamlGuard.check(text, where)
            collection = SigmaCollection.from_yaml(text, collect_errors=True)
        except ConfigError as exc:
            self.skipped[where] = str(exc)[:200]
            return
        except (SigmaError, ValueError, TypeError, AttributeError, RecursionError) as exc:
            self.skipped[where] = f"not a Sigma rule file: {type(exc).__name__}: {str(exc)[:160]}"
            return
        if not collection.rules:
            # Documents that are not mappings land in the collection's own errors, not in a rule.
            errors = list(getattr(collection, "errors", None) or [])
            self.skipped[where] = f"not a Sigma rule file: {str(errors[0])[:160] if errors else 'no rules in it'}"
            return
        for position, rule in enumerate(collection.rules):
            rule_id = str(rule.id) if getattr(rule, "id", None) else f"{where}#{position}"
            if isinstance(rule, SigmaCorrelationRule):
                self.skipped[rule_id] = "correlation and aggregation rules are not supported"
                continue
            if rule.errors:
                self.skipped[rule_id] = f"invalid rule: {str(rule.errors[0])[:160]}"
                continue
            source = rule.logsource
            formats = self.LOGSOURCES.get(((source.product or "").lower(), (source.service or "").lower()))
            if not formats:
                self.skipped[rule_id] = f"unsupported logsource {source.product}/{source.service}"
                continue
            try:
                queries = self._backend.convert_rule(rule)
            except (SigmaError, ValueError, TypeError, KeyError) as exc:
                self.skipped[rule_id] = f"conversion error: {str(exc)[:160]}"
                continue
            if not queries:
                self.skipped[rule_id] = "the rule converted to no query"
                continue
            level = str(rule.level).lower() if rule.level is not None else "medium"
            self.rules.append(
                _LoadedRule(
                    rule_id=rule_id,
                    version=str(rule.modified or rule.date or "1"),
                    title=(rule.title or rule_id)[:200],
                    description=(rule.description or "")[:1000],
                    severity=self.LEVELS.get(level, Severity.MEDIUM),
                    formats=formats,
                    where=" OR ".join(f"({query})" for query in queries),
                    attack=self.attack_ids(f"{tag.namespace}.{tag.name}" for tag in rule.tags),
                    references=[str(ref)[:300] for ref in rule.references[:10]],
                )
            )

    @staticmethod
    def attack_ids(tags: Any) -> list[str]:
        """``attack.t1562.008`` becomes ``T1562.008``; tactics and anything else are dropped."""
        found: list[str] = []
        for tag in tags:
            namespace, _, name = str(tag).lower().partition(".")
            if namespace == "attack" and _ATTACK.match(name):
                found.append(name.upper())
        return list(dict.fromkeys(found))

    def run(self, store: EventStore) -> list[DetectorHit]:
        import duckdb

        hits: list[DetectorHit] = []
        for rule in self.rules:
            marks = ", ".join("?" * len(rule.formats))
            sql = (
                f"SELECT record_id, principal, src_ip FROM events WHERE format IN ({marks}) "  # noqa: S608
                f"AND ({rule.where}) ORDER BY time NULLS LAST, record_id LIMIT {self.MAX_ROWS}"
            )
            try:
                rows = store.query(sql, list(rule.formats))
            except duckdb.Error as exc:
                self.skipped[rule.rule_id] = f"query failed: {str(exc)[:160]}"
                continue
            grouped: dict[str, list[str]] = defaultdict(list)
            for row in rows:
                grouped[self.subject(row["principal"], row["src_ip"])].append(row["record_id"])
            for subject, ids in sorted(grouped.items()):
                hits.append(
                    DetectorHit(
                        rule_id=rule.rule_id,
                        rule_source="sigma",
                        rule_version=rule.version,
                        title=rule.title,
                        description=rule.description,
                        severity=rule.severity,
                        subject=subject,
                        record_ids=ids[:MAX_RECORD_IDS],
                        total_records=len(ids),
                        attack=rule.attack,
                        references=rule.references,
                    )
                )
        return hits


# -- Stateful detectors ----------------------------------------------------------------------


class ErrorBurstDetector(Detector):
    """Many access-denied style errors from one principal inside a short window (GVA-ING-001)."""

    name = "error_burst"
    RULE = "GVA-ING-001"

    def __init__(self, window_s: int = 300, medium: int = 10, high: int = 50) -> None:
        super().__init__()
        if window_s < 1 or medium < 1 or high < medium:
            raise ConfigError("error burst needs window_s >= 1 and 1 <= medium <= high")
        self.window_s, self.medium, self.high = int(window_s), int(medium), int(high)

    def run(self, store: EventStore) -> list[DetectorHit]:
        errors = ", ".join("?" * len(ERROR_CODES))
        window = f"INTERVAL '{self.window_s} seconds'"
        sql = f"""
            SELECT principal, max(n) AS peak, arg_max(time, n) AS peak_end FROM (
                SELECT principal, time, count(*) OVER (
                    PARTITION BY principal ORDER BY time RANGE BETWEEN {window} PRECEDING AND CURRENT ROW
                ) AS n
                FROM events WHERE principal IS NOT NULL AND time IS NOT NULL AND error_code IN ({errors})
            ) GROUP BY principal HAVING max(n) >= ? ORDER BY peak DESC, principal
        """  # noqa: S608 - only an int and placeholders are formatted in
        hits: list[DetectorHit] = []
        for row in store.query(sql, [*ERROR_CODES, self.medium]):
            ids = store.query(
                f"SELECT record_id FROM events WHERE principal = ? AND error_code IN ({errors}) "  # noqa: S608
                f"AND time BETWEEN CAST(? AS TIMESTAMP) - {window} AND CAST(? AS TIMESTAMP) "
                f"ORDER BY time, record_id LIMIT {MAX_RECORD_IDS}",
                [row["principal"], *ERROR_CODES, row["peak_end"], row["peak_end"]],
            )
            peak = int(row["peak"])
            hits.append(
                DetectorHit(
                    rule_id=self.RULE,
                    rule_source="gva",
                    title="Burst of access-denied errors",
                    description=f"{peak} denied calls within {self.window_s} seconds.",
                    severity=Severity.HIGH if peak >= self.high else Severity.MEDIUM,
                    subject=row["principal"],
                    record_ids=[item["record_id"] for item in ids],
                    total_records=peak,
                    attack=["T1580"],
                    exact=False,
                )
            )
        return hits


class LoggingGapDetector(Detector):
    """Logging switched off (or a log sink deleted) and not switched back on soon (GVA-ING-002)."""

    name = "logging_gap"
    RULE = "GVA-ING-002"
    RESTARTS: ClassVar[dict[str, tuple[str, ...]]] = {
        "stoplogging": ("startlogging", "createtrail"),
        "deletetrail": ("createtrail",),
        "updatetrail": ("startlogging", "createtrail", "updatetrail"),
        "puteventselectors": ("puteventselectors",),
        "deleteflowlogs": ("createflowlogs",),
        "deletedetector": ("createdetector",),
        "microsoft.insights/diagnosticsettings/delete": ("microsoft.insights/diagnosticsettings/write",),
        "google.logging.v2.configservicev2.deletesink": ("google.logging.v2.configservicev2.createsink",),
    }

    def __init__(self, restart_window_s: int = 3600) -> None:
        super().__init__()
        self.restart_window_s = max(1, int(restart_window_s))

    def run(self, store: EventStore) -> list[DetectorHit]:
        tamper = list(self.RESTARTS)
        restarts = sorted({op for ops in self.RESTARTS.values() for op in ops})
        sql_tamper = (
            "SELECT record_id, principal, src_ip, lower(operation) AS op, time FROM events "  # noqa: S608
            f"WHERE lower(operation) IN ({', '.join('?' * len(tamper))}) AND error_code IS NULL "
            "ORDER BY time NULLS LAST, record_id"
        )
        sql_restart = (
            "SELECT lower(operation) AS op, time FROM events WHERE time IS NOT NULL AND error_code IS NULL "  # noqa: S608
            f"AND lower(operation) IN ({', '.join('?' * len(restarts))})"
        )
        events = store.query(sql_tamper, tamper)
        restart_times: dict[str, list[datetime]] = defaultdict(list)
        for row in store.query(sql_restart, restarts):
            restart_times[row["op"]].append(row["time"])
        window = timedelta(seconds=self.restart_window_s)
        groups: dict[tuple[str, Severity], list[str]] = defaultdict(list)
        for row in events:
            moment = row["time"]
            restored = moment is not None and any(
                moment < later <= moment + window for op in self.RESTARTS[row["op"]] for later in restart_times[op]
            )
            severity = Severity.MEDIUM if restored else Severity.HIGH
            groups[(self.subject(row["principal"], row["src_ip"]), severity)].append(row["record_id"])
        return [
            DetectorHit(
                rule_id=self.RULE,
                rule_source="gva",
                title="Audit logging turned off" + ("" if severity is Severity.HIGH else " and turned back on"),
                description=(
                    f"Logging was stopped or a log destination deleted with no restart within "
                    f"{self.restart_window_s} seconds."
                    if severity is Severity.HIGH
                    else "Logging was stopped or changed and restarted soon after."
                ),
                severity=severity,
                subject=subject,
                record_ids=ids[:MAX_RECORD_IDS],
                total_records=len(ids),
                attack=["T1562.008"],
            )
            for (subject, severity), ids in sorted(groups.items(), key=lambda item: (item[0][0], -item[0][1]))
        ]


def read_only_operation(operation: str) -> bool:
    """True for operations that only read: Get*, List*, Describe*, Head*, Lookup*, Read*, ``REST.GET.*``."""
    tokens = [t for t in re.split(r"[./:]", operation) if t]
    if not tokens:
        return True
    last = tokens[-1].lower()
    if last.startswith(("get", "list", "describe", "head", "lookup", "read", "search")):
        return True
    return any(token.upper() in {"GET", "HEAD"} for token in tokens)


class FirstSeenDetector(Detector):
    """Principals, regions and write operations this source has never shown before.

    The first run for a source only records a baseline (and says so); later runs report what
    is new against it: GVA-ING-003 (principal), GVA-ING-004 (region), GVA-ING-005 (write
    operation for a known principal).
    """

    name = "first_seen"
    MAX_HITS_PER_KIND = 50

    def __init__(
        self, baseline: BaselineStore, source_key: str, now: datetime | None = None, *, record: bool = True
    ) -> None:
        super().__init__()
        self.baseline = baseline
        self.source_key = source_key
        self.now = now or datetime.now(UTC)
        # False for a dry run: compare against the baseline but never add to it.
        self.record = record

    def run(self, store: EventStore) -> list[DetectorHit]:
        principals = self._first_rows(store, "principal")
        regions = self._first_rows(store, "region")
        operations = {
            f"{row['principal']}\x1f{row['operation']}": row
            for row in store.query(
                "SELECT principal, operation, arg_min(record_id, time) AS record_id, count(*) AS n FROM events "
                "WHERE principal IS NOT NULL AND operation IS NOT NULL GROUP BY principal, operation "
                "ORDER BY principal, operation LIMIT 10000"
            )
            if not read_only_operation(row["operation"])
        }
        if not self.baseline.has_baseline(self.source_key):
            if not self.record:
                self.warnings.append(f"no baseline yet for {self.source_key}; a dry run does not create one")
                return []
            self.warnings.append(f"baseline created for {self.source_key}")
            self._record(principals, regions, operations)
            return []
        hits: list[DetectorHit] = []
        new_principals = set(principals) - self.baseline.seen(self.source_key, "principal", set(principals))
        for value in sorted(new_principals)[: self.MAX_HITS_PER_KIND]:
            row = principals[value]
            hits.append(self._hit("GVA-ING-003", Severity.LOW, f"First activity from {value}", value, row))
        new_regions = set(regions) - self.baseline.seen(self.source_key, "region", set(regions))
        for value in sorted(new_regions)[: self.MAX_HITS_PER_KIND]:
            row = regions[value]
            subject = self.subject(row.get("principal"), row.get("src_ip"))
            hits.append(self._hit("GVA-ING-004", Severity.MEDIUM, f"First activity in region {value}", subject, row))
        new_operations = set(operations) - self.baseline.seen(self.source_key, "principal_operation", set(operations))
        for value in sorted(new_operations)[: self.MAX_HITS_PER_KIND]:
            row = operations[value]
            if row["principal"] in new_principals:
                continue  # everything a new principal does is new; the principal hit covers it
            title = f"First use of {row['operation']} by this principal"
            hits.append(self._hit("GVA-ING-005", Severity.LOW, title, row["principal"], row))
        if self.record:
            self._record(principals, regions, operations)
        return hits

    def _first_rows(self, store: EventStore, column: Literal["principal", "region"]) -> dict[str, dict[str, Any]]:
        sql = (
            f"SELECT {column} AS value, arg_min(record_id, time) AS record_id, "  # noqa: S608 - fixed column name
            f"arg_min(principal, time) AS principal, arg_min(src_ip, time) AS src_ip, count(*) AS n "
            f"FROM events WHERE {column} IS NOT NULL GROUP BY {column} ORDER BY {column} LIMIT 10000"
        )
        return {row["value"]: row for row in store.query(sql)}

    def _hit(self, rule: str, severity: Severity, title: str, subject: str, row: dict[str, Any]) -> DetectorHit:
        return DetectorHit(
            rule_id=rule,
            rule_source="gva",
            title=title[:200],
            description="Not seen from this source in earlier runs.",
            severity=severity,
            subject=subject,
            record_ids=[row["record_id"]] if row.get("record_id") else [],
            total_records=int(row.get("n") or 1),
            exact=False,
        )

    def _record(self, principals: dict[str, Any], regions: dict[str, Any], operations: dict[str, Any]) -> None:
        self.baseline.record(self.source_key, "principal", set(principals), self.now)
        self.baseline.record(self.source_key, "region", set(regions), self.now)
        self.baseline.record(self.source_key, "principal_operation", set(operations), self.now)
