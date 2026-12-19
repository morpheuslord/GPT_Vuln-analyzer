"""The rule engine: runs every compiled rule on the read-only event store and credits each rule's author.

Rules run in a fixed order (level high to low, then id), after the rules whose formats are not in the
store have been counted as "no data" and left alone. One failing query is recorded and the rest go on;
running out of time budget stops the run with a warning, never with a failure.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel

from gva.core.evidence import Severity
from gva.ingest.detectors import MAX_RECORD_IDS, Detector, DetectorHit
from gva.rules.model import GVA_SOURCE, RuleFormat, RuleSpec

if TYPE_CHECKING:
    from gva.ingest.store import EventStore
    from gva.rules.audit import RulesLog
    from gva.rules.catalogue import CatalogueEntry, RuleCatalogue
    from gva.rules.compiler import RuleCompiler

__all__ = ["RuleEngine", "RuleSourceStats"]


class RuleSourceStats(BaseModel):
    """What one rule source did in a run: how many rules it brought, how many could run, how many hit."""

    source_id: str
    name: str = ""
    license: str = ""
    commit: str | None = None
    fetched_at: datetime | None = None
    # Rules read from the source, rules that could not be used (with a reason), rules switched off.
    loaded: int = 0
    skipped: int = 0
    disabled: int = 0
    # Rules whose formats are in the store, rules actually queried, hits found.
    applicable: int = 0
    run: int = 0
    hits: int = 0
    # Rules left alone because the store holds none of their formats; queries that failed; rules cut by the budget.
    no_data: int = 0
    failed: int = 0
    budget_cut: int = 0
    # Rules whose result hit a row cap, so some matching records were left out.
    capped: int = 0
    # Stored records the source's applicable rules can read, and time spent.
    records: int = 0
    seconds: float = 0.0

    def age_text(self, now: datetime | None = None) -> str:
        """Where the rules came from and how old they are, in plain words."""
        if self.source_id == GVA_SOURCE:
            return "bundled with GVA"
        if self.fetched_at is None:
            return "your own rule folders"
        days = ((now or datetime.now(UTC)) - self.fetched_at).days
        when = "today" if days <= 0 else f"{days} day{'s' if days != 1 else ''} ago"
        return f"downloaded {when}" + (f" (commit {self.commit[:8]})" if self.commit else "")

    def note(self) -> str:
        """One line for the coverage section and the progress display."""
        parts = [f"{self.loaded} rules loaded", f"{self.applicable} applicable", f"{self.run} run"]
        if self.no_data:
            parts.append(f"{self.no_data} without data")
        if self.failed:
            parts.append(f"{self.failed} failed")
        if self.budget_cut:
            parts.append(f"{self.budget_cut} cut by the time budget")
        if self.capped:
            parts.append(f"{self.capped} hit a row cap")
        return f"{', '.join(parts)}; {self.age_text()}"


class RuleEngine(Detector):
    """Runs the catalogue's compiled rules over the store and turns matches into attributed hits."""

    name = "rules"
    # A rule that takes longer than this is named in the log as slow.
    SLOW_S = 5.0
    MAX_WARNINGS = 50

    def __init__(
        self,
        catalogue: RuleCatalogue,
        compiler: RuleCompiler,
        log: RulesLog,
        max_rows: int,
        time_budget_s: int,
        query_timeout_s: int,
    ) -> None:
        super().__init__()
        self.catalogue = catalogue
        self.compiler = compiler
        self.log = log
        self.max_rows = max(1, int(max_rows))
        self.time_budget_s = max(0, int(time_budget_s))
        self.query_timeout_s = max(1, int(query_timeout_s))
        self.stats: dict[str, RuleSourceStats] = {k: v.model_copy() for k, v in catalogue.source_stats.items()}

    # -- the run ---------------------------------------------------------------------------

    def run(self, store: EventStore) -> list[DetectorHit]:
        self.compiler.prepare(store)
        counts = store.query("SELECT format, count(*) AS n FROM events GROUP BY 1")
        present = {row["format"]: int(row["n"]) for row in counts}
        queue = self._plan(present)
        started = time.monotonic()
        hits: list[DetectorHit] = []
        for position, entry in enumerate(queue):
            if self.time_budget_s and time.monotonic() - started > self.time_budget_s:
                self._stop_for_budget(queue[position:])
                break
            hits.extend(self._run_rule(store, entry))
        self._summarise()
        return hits

    def _plan(self, present: dict[str, int]) -> list[CatalogueEntry]:
        """The rules to query, in fixed order. Rules without data in the store are only counted."""
        total = sum(present.values())
        queue: list[CatalogueEntry] = []
        formats: dict[str, set[str]] = {}
        for entry in self.catalogue.entries:
            if not entry.enabled:
                continue
            stats = self._stats(entry.spec)
            if entry.pending:
                # A lazy catalogue has not compiled this rule yet; only a rule whose log source has data is worth it.
                resolved = self.compiler.catalog.resolve(entry.spec.logsource)
                if resolved is None or not self._has_data(entry.spec, list(resolved.formats), present, total):
                    stats.no_data += 1
                    continue
                self.catalogue.compile_entry(entry)
            if entry.compiled is None:
                stats.skipped += entry.reason.startswith("cannot run")
                continue
            names = entry.compiled.formats
            if not self._has_data(entry.spec, names, present, total):
                stats.no_data += 1
                continue
            stats.applicable += 1
            queue.append(entry)
            wanted = {"*"} if self._reads_everything(entry.spec, names) else set(names)
            formats.setdefault(entry.spec.provenance.source_id, set()).update(wanted)
        for source_id, wanted in formats.items():
            self.stats[source_id].records = total if "*" in wanted else sum(present.get(name, 0) for name in wanted)
        queue.sort(key=lambda entry: (-int(entry.spec.level), entry.spec.id))
        if self.catalogue.lazy:
            self.catalogue.finish_compiling()
        return queue

    def _reads_everything(self, spec: RuleSpec, formats: list[str]) -> bool:
        """Rules that read a GVA family (or name no format) are chosen by record class, not by format."""
        if not formats:
            return True
        entry = self.compiler.catalog.resolve(spec.logsource)
        return entry is not None and entry.family is not None

    def _has_data(self, spec: RuleSpec, formats: list[str], present: dict[str, int], total: int) -> bool:
        if self._reads_everything(spec, formats):
            return total > 0
        return any(name in present for name in formats)

    def _stats(self, spec: RuleSpec) -> RuleSourceStats:
        source = spec.provenance.source_id
        if source not in self.stats:
            self.stats[source] = RuleSourceStats(source_id=source, name=spec.provenance.source_name)
        return self.stats[source]

    # -- one rule --------------------------------------------------------------------------

    def _run_rule(self, store: EventStore, entry: CatalogueEntry) -> list[DetectorHit]:
        import duckdb

        if entry.compiled is None:
            return []  # a skipped rule has nothing to run
        spec, stats = entry.spec, self._stats(entry.spec)
        began = time.monotonic()
        try:
            rows = store.query(entry.compiled.sql, timeout_s=self.query_timeout_s)
        except (duckdb.Error, duckdb.InterruptException, ValueError, TypeError) as exc:
            stats.failed += 1
            stats.seconds += time.monotonic() - began
            took = time.monotonic() - began
            why = f"timed out after {self.query_timeout_s}s" if took >= self.query_timeout_s else str(exc)[:200]
            self._warn(f"rule {spec.id} failed: {why}")
            self.log.event("run", f"rule {spec.id} failed: {why}", level="warning", source=spec.provenance.source_id)
            return []
        seconds = time.monotonic() - began
        stats.run += 1
        stats.seconds += seconds
        if seconds >= self.SLOW_S:
            message = f"rule {spec.id} was slow: {seconds:.1f}s"
            self.log.event("run", message, level="warning", source=spec.provenance.source_id, seconds=round(seconds, 2))
        self._note_cap(spec, stats, rows)
        rows = rows[: self.max_rows]
        found = self._correlation_hits(spec, rows) if spec.correlation else self._event_hits(spec, rows)
        stats.hits += len(found)
        return found

    def _note_cap(self, spec: RuleSpec, stats: RuleSourceStats, rows: list[dict[str, Any]]) -> None:
        """Say so when a rule's rows were cut by the compiler's row cap or by ``max_rows``."""
        cap = self.max_rows if len(rows) > self.max_rows else None
        if cap is None and spec.correlation is None and len(rows) >= self.compiler.MAX_EVENT_ROWS:
            cap = self.compiler.MAX_EVENT_ROWS
        if cap is None:
            return
        stats.capped += 1
        message = f"rule {spec.id} reached its row cap of {cap}: some matching records were left out"
        self._warn(message)
        self.log.event("run", message, level="warning", source=spec.provenance.source_id, rule=spec.id, cap=cap)

    def _stop_for_budget(self, left: list[CatalogueEntry]) -> None:
        for entry in left:
            self._stats(entry.spec).budget_cut += 1
        message = f"time budget of {self.time_budget_s}s used up: {len(left)} rules were not run"
        self._warn(message)
        self.log.event("run", message, level="warning", not_run=len(left))

    def _summarise(self) -> None:
        for source_id, stats in self.stats.items():
            self.log.event(
                "run",
                f"{source_id}: {stats.note()}, {stats.hits} hits",
                source=source_id,
                loaded=stats.loaded,
                applicable=stats.applicable,
                run=stats.run,
                hits=stats.hits,
                no_data=stats.no_data,
                failed=stats.failed,
                seconds=round(stats.seconds, 2),
            )

    def _warn(self, message: str) -> None:
        if len(self.warnings) < self.MAX_WARNINGS:
            self.warnings.append(message[:400])

    # -- hits ------------------------------------------------------------------------------

    def _event_hits(self, spec: RuleSpec, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        """One hit per subject; its severity is the rule's level, raised if any record matched an escalation."""
        grouped: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            grouped.setdefault(str(row["subject"]), []).append(row)
        hits = []
        for subject, items in sorted(grouped.items()):
            severity = self._raised(spec.level, [item["escalated_level"] for item in items])
            ids = [item["record_id"] for item in items]
            hits.append(self._hit(spec, subject, severity, ids[:MAX_RECORD_IDS], len(ids), spec.description))
        return hits

    def _correlation_hits(self, spec: RuleSpec, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        """One hit per group that reached a band; its severity is the band's, raised by any escalation."""
        if spec.correlation is None:
            return []
        hits = []
        for row in rows:
            band = Severity.parse(row["severity"]) if row.get("severity") else spec.level
            severity = self._raised(band, [row.get("escalated_level")])
            note = f"{row['peak']} matches inside {spec.correlation.timespan_s} seconds."
            hits.append(
                self._hit(
                    spec,
                    str(row["subject"]),
                    severity,
                    list(row.get("record_ids") or [])[:MAX_RECORD_IDS],
                    int(row.get("total") or 0),
                    f"{spec.description} {note}".strip(),
                )
            )
        return hits

    @staticmethod
    def _raised(base: Severity, levels: list[str | None]) -> Severity:
        """The highest of ``base`` and any escalation level that fired."""
        return max([base, *(Severity.parse(level) for level in levels if level)])

    @staticmethod
    def _hit(spec: RuleSpec, subject: str, severity: Severity, ids: list[str], total: int, text: str) -> DetectorHit:
        origin = spec.provenance
        own = origin.source_id == GVA_SOURCE
        # Rules GVA wrote keep the old "gva" and "sigma" source names; every other source is named by its id.
        source = ("sigma" if origin.format is RuleFormat.SIGMA else GVA_SOURCE) if own else origin.source_id
        return DetectorHit(
            rule_id=spec.id,
            rule_source=source,
            rule_version=(origin.commit or "1")[:12],
            rule_author="" if own else (spec.author or origin.credit)[:300],
            rule_license="" if own else origin.license,
            rule_pack="" if own else origin.source_name,
            rule_format=origin.format.value,
            title=spec.title[:200],
            description=text[:1000],
            severity=severity,
            subject=subject[:512] or "(unknown)",
            record_ids=ids,
            total_records=total,
            attack=list(spec.attack),
            references=[ref[:300] for ref in spec.references[:10]],
            exact=spec.correlation is None,
        )
