"""Turns a ``RuleSpec`` into one DuckDB query over the event store.

The Sigma detection goes through the hardened ``DuckDbSigmaBackend`` (every literal escaped, every
field path checked), with fields read through a field map instead of straight from the raw JSON.
Plain rules give one row per matching record; correlations give one row per group at its peak
inside a sliding window. Nothing from a rule file is ever pasted into SQL unescaped.

Rows of an **event** rule: ``record_id, time, subject, escalated_level``.

Rows of a **correlation** rule: ``subject, peak, severity, first_time, last_time, record_ids`` (at most 20),
``total, escalated_level``. ``peak`` is the most matching records (or distinct values, or the largest sum)
inside any window of ``timespan_s`` seconds, both ends inclusive, so two records exactly ``timespan_s`` apart
share a window. ``total`` is the number of records in that peak window. For a temporal rule ``peak`` is the
number of complete in-order sequences, and ``total`` the distinct records they use. ``severity`` is the highest
band the peak reaches (groups below the lowest band give no row). ``escalated_level`` is the highest escalation
level whose selection matched any record of the hit, or NULL.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any, Literal

from pydantic import BaseModel

from gva.core.evidence import Severity
from gva.ingest.detectors import backend_class
from gva.ingest.store import EventStore
from gva.rules.fields import (
    ALL_COLUMNS,
    EVENT_COLUMNS,
    FAMILY_COLUMNS,
    FAMILY_ROWS,
    UDFS,
    VIRTUAL_FIELDS,
    FieldCatalog,
    LogSourceEntry,
    relation_sql,
)
from gva.rules.model import CorrelationType, RuleSkipped, RuleSpec

__all__ = ["CompiledRule", "RuleCompiler"]


class CompiledRule(BaseModel):
    """One rule, compiled. ``sql`` takes no parameters and reads the read-only ``events`` table."""

    spec: RuleSpec
    formats: list[str]
    kind: Literal["event", "correlation"]
    sql: str


class _Plan:
    """Everything the SQL builders need about one rule, resolved once."""

    def __init__(self, spec: RuleSpec, entry: LogSourceEntry, catalog: FieldCatalog, rows: int = FAMILY_ROWS) -> None:
        self.spec = spec
        self.entry = entry
        self.catalog = catalog
        self.fieldmap = spec.fieldmap or entry.fieldmap
        # Pass-through belongs to the log source's own map; a map the rule asks for brings its own rules.
        self.unmapped = entry.unmapped if self.fieldmap == entry.fieldmap else "none"
        if self.fieldmap not in catalog.maps:
            raise RuleSkipped("map", f"unknown field map {self.fieldmap[:60]}")
        self.relation = relation_sql(entry.family or "events", rows)
        self.backend = backend_class()()
        self.backend.field_resolver = self.field

    def field(self, name: str) -> str:
        ref = self.catalog.reference(self.fieldmap, name, self.unmapped)
        # A column only exists in the relation the rule reads (a DNS query is no column of a network flow);
        # a virtual field is checked through the columns its SQL reads.
        available = FAMILY_COLUMNS.get(self.entry.family or "", EVENT_COLUMNS)
        if ref.kind == "col":
            needed = {ref.path}
        elif ref.kind == "virtual":
            needed = set(re.findall(r"[a-z_]+", re.sub(r"'[^']*'", "", VIRTUAL_FIELDS[ref.path].sql))) & ALL_COLUMNS
        else:
            # raw: and ocsf: read a column of that name, which only the events table has.
            needed = {ref.kind}
        if missing := sorted(needed - set(available)):
            raise RuleSkipped("compile", f"field {name[:60]} needs {missing[0]}, which this log source does not have")
        return ref.sql()

    @property
    def literal(self) -> Callable[[str], str]:
        literal: Callable[[str], str] = self.backend.literal
        return literal


class RuleCompiler:
    """Compiles rules against one ``FieldCatalog``."""

    DEFAULT_EVENT_ROWS = 10_000
    DEFAULT_CORRELATION_ROWS = 2_000_000
    MAX_RECORDS = 20

    def __init__(self, catalog: FieldCatalog, max_rows: int | None = None, family_rows: int = FAMILY_ROWS) -> None:
        """``max_rows`` bounds what one rule reads or returns; ``family_rows`` bounds each family relation."""
        self.catalog = catalog
        self.family_rows = max(1, family_rows)
        self.event_rows = self.DEFAULT_EVENT_ROWS
        self.correlation_rows = self.DEFAULT_CORRELATION_ROWS
        if max_rows is not None:
            self.event_rows = min(self.event_rows, max(1, max_rows))
            self.correlation_rows = min(self.correlation_rows, max(1, max_rows))

    # -- public ----------------------------------------------------------------------------

    def prepare(self, store: EventStore) -> None:
        """Register the Python functions the compiled SQL calls (entropy, sign-in outcome, URL decode...)."""
        for udf in UDFS:
            store.register_function(udf.name, udf.function, list(udf.params), udf.returns, udf.special_nulls)

    def compile(self, spec: RuleSpec) -> CompiledRule:
        """SQL for ``spec``; raises ``RuleSkipped`` (with a reason and stage) when it cannot run."""
        entry = self.catalog.resolve(spec.logsource)
        if entry is None:
            raise RuleSkipped("map", f"unsupported logsource {spec.logsource.label()}")
        from sigma.exceptions import SigmaError

        plan = _Plan(spec, entry, self.catalog, self.family_rows)
        try:
            sql = self._correlation(plan) if spec.correlation is not None else self._event(plan)
        except (SigmaError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
            raise RuleSkipped("compile", f"{type(exc).__name__}: {str(exc)[:200]}") from None
        if entry.family and "CAST(raw AS VARCHAR)" in sql:
            raise RuleSkipped("compile", f"keyword searches are not available on {entry.family} logs")
        return CompiledRule(
            spec=spec, formats=list(entry.formats), kind="correlation" if spec.correlation else "event", sql=sql
        )

    # -- pieces ----------------------------------------------------------------------------

    def _render(self, plan: _Plan, condition: str | list[str] | None = None) -> str:
        """The ``WHERE`` text of the rule's detection (or of one named selection), fields read through the map."""
        from sigma.rule import SigmaRule

        detection: dict[str, Any] = dict(plan.spec.detection)
        if condition is not None:
            if isinstance(condition, str) and condition not in plan.spec.detection:
                raise RuleSkipped("compile", f"the rule has no selection named {condition[:60]}")
            detection["condition"] = condition
        source = {key: value for key, value in plan.spec.logsource.model_dump().items() if value}
        rule = SigmaRule.from_dict(
            {"title": (plan.spec.title or plan.spec.id)[:200], "logsource": source, "detection": detection}
        )
        queries = plan.backend.convert_rule(rule)
        if not queries:
            raise RuleSkipped("compile", "the rule converted to no query")
        return " OR ".join(f"({query})" for query in queries)

    def _filters(self, plan: _Plan) -> str:
        """Extra ``AND`` terms the log source implies (formats, OCSF classes, event ids). Family relations need none."""
        entry = plan.entry
        if entry.family:
            return ""
        terms = []
        if entry.formats:
            terms.append(f"format IN ({', '.join(plan.literal(f) for f in entry.formats)})")
        if entry.classes:
            terms.append(f"class_uid IN ({', '.join(str(int(c)) for c in entry.classes)})")
        if entry.operations:
            terms.append(f"operation IN ({', '.join(plan.literal(o) for o in entry.operations)})")
        return "".join(f" AND {term}" for term in terms)

    def _subject(self, plan: _Plan, names: list[str]) -> str:
        """The subject text of a hit: the named fields joined, else the entry's default, else principal or IP."""
        names = names or plan.spec.subject_fields or plan.entry.subject
        if not names:
            return "coalesce(principal, src_ip, '(unknown)')" if not plan.entry.family else "'(unknown)'"
        parts = [f"CAST({plan.field(name)} AS VARCHAR)" for name in names]
        joined = parts[0] if len(parts) == 1 else f"nullif(concat_ws(' / ', {', '.join(parts)}), '')"
        return f"coalesce({joined}, '(unknown)')"

    def _escalations(self, plan: _Plan) -> list[tuple[Severity, str]]:
        """(level, WHERE text) per escalation, highest level first."""
        found = [(Severity.parse(e.level), self._render(plan, e.selection)) for e in plan.spec.escalations]
        return sorted(found, key=lambda item: -item[0])

    @staticmethod
    def _level_case(levels: list[tuple[Severity, str]]) -> str:
        """A CASE giving the highest level whose test is true, or NULL. ``levels`` is highest first."""
        if not levels:
            return "CAST(NULL AS VARCHAR)"
        branches = " ".join(f"WHEN {test} THEN '{level.name.lower()}'" for level, test in levels)
        return f"CASE {branches} END"

    def _band_case(self, plan: _Plan, value: str) -> tuple[str, int]:
        """(CASE giving the severity of ``value``, the lowest threshold)."""
        corr = plan.spec.correlation
        if corr is None:
            raise RuleSkipped("compile", "the rule has no correlation")
        bands = sorted(
            ((Severity.parse(name), int(limit)) for name, limit in corr.bands.items()),
            key=lambda item: -item[0],
        )
        branches = " ".join(f"WHEN {value} >= {limit} THEN '{level.name.lower()}'" for level, limit in bands)
        return f"CASE {branches} END", min(limit for _, limit in bands)

    # -- event rules -----------------------------------------------------------------------

    def _event(self, plan: _Plan) -> str:
        where = self._render(plan)
        escalated = self._level_case(self._escalations(plan))
        return (
            f"WITH base AS ({plan.relation}) "  # noqa: S608  # nosec B608
            f"SELECT record_id, time, subject, escalated_level FROM ("
            f"SELECT record_id, time, {self._subject(plan, [])} AS subject, {escalated} AS escalated_level, "
            f"row_number() OVER (PARTITION BY {self._subject(plan, [])} ORDER BY time NULLS LAST, record_id) AS nth "
            f"FROM base WHERE ({where}){self._filters(plan)} "
            # The cap takes every subject's first record before any subject's second, so one noisy
            # source cannot push a quieter one out of the result.
            f"ORDER BY nth, time NULLS LAST, record_id LIMIT {self.event_rows}) "
            f"ORDER BY time NULLS LAST, record_id"
        )

    # -- correlation rules -----------------------------------------------------------------

    def _correlation(self, plan: _Plan) -> str:
        corr = plan.spec.correlation
        if corr is None:
            raise RuleSkipped("compile", "the rule has no correlation")
        names = list(corr.group_by)
        subject = self._subject(plan, names)
        escalations = self._escalations(plan)
        esc_columns = "".join(f", COALESCE({test}, FALSE) AS e{i}" for i, (_, test) in enumerate(escalations))
        esc_case = self._level_case([(level, f"bool_or(h.e{i})") for i, (level, _) in enumerate(escalations)])
        window = f"INTERVAL ({int(corr.timespan_s)}) SECOND"
        if corr.type is CorrelationType.TEMPORAL:
            return self._temporal(plan, subject, escalations, window)
        value = ""
        extra = ""
        if corr.type is CorrelationType.VALUE_COUNT:
            value = f", CAST({plan.field(corr.field or '')} AS VARCHAR) AS val"
            extra = " AND val IS NOT NULL"
            aggregate = "count(DISTINCT val) %s"
        elif corr.type is CorrelationType.VALUE_SUM:
            value = f", TRY_CAST({plan.field(corr.field or '')} AS DOUBLE) AS val"
            extra = " AND val IS NOT NULL"
            aggregate = "sum(val) %s"
        else:
            aggregate = "count(*) %s"
        over = f"OVER (PARTITION BY subj ORDER BY time RANGE BETWEEN {window} PRECEDING AND CURRENT ROW)"
        where = self._render(plan)
        severity, floor = self._band_case(plan, "b.peak")
        return (
            f"WITH base AS ({plan.relation}), "  # noqa: S608  # nosec B608
            f"cand AS (SELECT record_id, time, {subject} AS subj{value}{esc_columns} "
            f"FROM base WHERE time IS NOT NULL AND ({where}){self._filters(plan)}), "
            f"hit AS (SELECT * FROM cand WHERE TRUE{extra} ORDER BY time, record_id LIMIT {self.correlation_rows}), "
            f"win AS (SELECT *, {aggregate % over} AS n FROM hit), "
            f"peaks AS (SELECT subj, max(n) AS peak FROM win GROUP BY subj), "
            f"best AS (SELECT w.subj, w.time AS end_time, p.peak FROM win w JOIN peaks p "
            f"ON w.subj = p.subj AND w.n = p.peak "
            f"QUALIFY row_number() OVER (PARTITION BY w.subj ORDER BY w.time) = 1) "
            f"SELECT b.subj AS subject, b.peak AS peak, {severity} AS severity, "
            f"min(h.time) AS first_time, max(h.time) AS last_time, "
            f"list(h.record_id ORDER BY h.time, h.record_id)[1:{self.MAX_RECORDS}] AS record_ids, "
            f"count(*) AS total, {esc_case} AS escalated_level "
            f"FROM best b JOIN hit h ON h.subj = b.subj AND h.time BETWEEN b.end_time - {window} AND b.end_time "
            f"WHERE b.peak >= {floor} GROUP BY b.subj, b.peak ORDER BY b.subj"
        )

    def _temporal(self, plan: _Plan, subject: str, escalations: list[tuple[Severity, str]], window: str) -> str:
        """Steps in order inside the window: each record of the sequence comes strictly after the one before.

        Each record that matches the first step starts a chain; every later step takes the earliest
        record after the previous one, no later than ``timespan_s`` after the first. A step name that
        repeats in the sequence needs a separate record each time.
        """
        corr = plan.spec.correlation
        if corr is None:
            raise RuleSkipped("compile", "the rule has no correlation")
        steps = list(corr.sequence)
        distinct = list(dict.fromkeys(steps))
        flags = {name: f"f{i}" for i, name in enumerate(distinct)}
        flag_columns = "".join(f", {self._render(plan, name)} AS {flags[name]}" for name in distinct)
        any_flag = " OR ".join(flags.values())
        esc_columns = "".join(f", COALESCE({test}, FALSE) AS e{i}" for i, (_, test) in enumerate(escalations))
        carried = "".join(f", e{i}" for i in range(len(escalations)))
        chain = [
            f"c1 AS (SELECT subj, time AS t1, time AS tp, seq AS sp, [record_id] AS ids{carried} "  # noqa: S608  # nosec B608
            f"FROM hit WHERE {flags[steps[0]]})"
        ]
        for position, name in enumerate(steps[1:], start=2):
            merged = "".join(f", (c.e{i} OR h.e{i}) AS e{i}" for i in range(len(escalations)))
            # ASOF takes, per chain, the nearest later record of this step in one sorted pass.
            chain.append(
                f"c{position} AS (SELECT c.subj, c.t1, h.time AS tp, h.seq AS sp, "  # noqa: S608  # nosec B608
                f"list_append(c.ids, h.record_id) AS ids{merged} "
                f"FROM c{position - 1} c ASOF JOIN (SELECT * FROM hit WHERE {flags[name]}) h "
                f"ON c.subj = h.subj AND c.sp < h.seq WHERE h.time <= c.t1 + {window})"
            )
        last = f"c{len(steps)}"
        esc_agg = self._level_case([(level, f"bool_or(e{i})") for i, (level, _) in enumerate(escalations)])
        severity, floor = self._band_case(plan, "g.peak")
        return (
            f"WITH base AS ({plan.relation}), "  # noqa: S608  # nosec B608
            f"pool AS (SELECT * FROM (SELECT record_id, time, {subject} AS subj{flag_columns}{esc_columns} "
            f"FROM base WHERE time IS NOT NULL{self._filters(plan)}) WHERE {any_flag} "
            f"ORDER BY time, record_id LIMIT {self.correlation_rows}), "
            f"hit AS (SELECT *, row_number() OVER (PARTITION BY subj ORDER BY time, record_id) AS seq "
            f"FROM pool), "
            # Chains share records, so the distinct records are counted from one row per (subject, record).
            f"{', '.join(chain)}, "
            f"used AS (SELECT subj, rid FROM (SELECT DISTINCT subj, unnest(ids) AS rid FROM {last})), "
            f"seen AS (SELECT subj, count(*) AS total, list_sort(list(rid))[1:{self.MAX_RECORDS}] AS record_ids "
            f"FROM used GROUP BY subj), "
            f"made AS (SELECT subj, count(*) AS peak, min(t1) AS first_time, max(tp) AS last_time, "
            f"{esc_agg} AS escalated_level FROM {last} GROUP BY subj) "
            f"SELECT g.subj AS subject, g.peak AS peak, {severity} AS severity, g.first_time, g.last_time, "
            f"s.record_ids, s.total, g.escalated_level FROM made g JOIN seen s ON s.subj = g.subj "
            f"WHERE g.peak >= {floor} ORDER BY g.subj"
        )
