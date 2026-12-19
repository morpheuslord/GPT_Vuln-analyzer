"""``score``: prioritise findings and CVEs with CVSS, KEV, EPSS and SSVC, all computed in code.

``collect`` reads the upstream findings (or the CVE ids and CPE strings given directly) and looks
every CVE up in the local intel snapshot, opened read-only. It never contacts a target. ``analyse``
then scores each item: CVSS from the stored vector, SSVC inputs from KEV, ExploitDB, EPSS and the
vector, and the SSVC outcome mapped to a severity. A finding without a CVE falls back to the rule
defaults table; whatever is not backed by evidence is listed as assumed. The score never lowers a
finding's own severity and a missing value is never taken as zero.

A model may explain the result and draft detection rules through ``draft_rule``; it never supplies
an identifier, a score or a count.
"""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from gva.core.evidence import Coverage, DeterministicReport, DetFinding, Fact, Severity
from gva.core.findings import Claim, FindingSet, VerificationStatus
from gva.core.progress import ProgressReporter
from gva.core.tool import RawObservation, Tool, ToolSpec
from gva.errors import ConfigError, IntelUnavailable
from gva.intel.cvss import CvssScorer, CvssVector
from gva.intel.enrichment import CPE_SPLIT, CpeMatcher, CveCandidate, CveRecord, EnrichmentService
from gva.intel.feeds.kev import CVE_RE
from gva.intel.ssvc import MissionWellbeing, SsvcDecision, SsvcInputs, SsvcTree
from gva.intel.store import IntelStore
from gva.scope import SafetyTier
from gva.tools import coverage_words as words
from gva.tools.scoring.rule_defaults import CWE_SHAPE, RuleScoring
from gva.tools.scoring.rules import RuleDrafter

if TYPE_CHECKING:
    from pydantic_ai import Tool as AgentTool

    from gva.core.run import RunContext

MAX_CVES = 1000
MAX_CPES = 200
MAX_ITEMS = 5000
MAX_CVES_PER_FINDING = 50
MAX_CANDIDATES_PER_CPE = 25
SUBJECT = "score"


class AssetContext(BaseModel):
    """How much the scored systems matter (SSVC Mission & Well-being).

    ``mission_wellbeing`` applies to everything; ``per_subject`` overrides it for one subject (a host,
    a URL, a CVE id). Leaving both out means "not told", which the score lists as an assumption.
    """

    model_config = ConfigDict(extra="forbid")

    mission_wellbeing: MissionWellbeing | None = None
    per_subject: dict[str, MissionWellbeing] = Field(default_factory=dict, max_length=10_000)

    def mission_for(self, subject: str) -> MissionWellbeing | None:
        """The mission value for a subject, or None when nobody said."""
        wanted = subject.strip().casefold()
        for name, value in self.per_subject.items():
            if name.strip().casefold() == wanted:
                return value
        return self.mission_wellbeing


class ScoreInput(BaseModel):
    """What to score: upstream findings, CVE ids, CPE strings, or any mix.

    ``cves`` is the primary field, so ``gva scan score --cve CVE-2021-44228`` (or ``--target``) fills
    it; a comma-separated string is split. Findings normally arrive through ``--findings FILE`` or
    ``--run ID`` rather than this model.
    """

    model_config = ConfigDict(extra="forbid")

    cves: list[str] = Field(default_factory=list, max_length=MAX_CVES, json_schema_extra={"primary": True})
    findings: FindingSet | None = None
    cpes: list[str] = Field(default_factory=list, max_length=MAX_CPES)
    asset: AssetContext = Field(default_factory=AssetContext)

    @field_validator("cves", mode="before")
    @classmethod
    def _split_cves(cls, value: Any) -> Any:
        return [part.strip() for part in value.split(",") if part.strip()] if isinstance(value, str) else value

    @field_validator("cpes", mode="before")
    @classmethod
    def _split_cpes(cls, value: Any) -> Any:
        # CPE fields may contain an escaped comma ("\,"), which is not a separator.
        if isinstance(value, str):
            return [part.strip() for part in re.split(r"(?<!\\),", value) if part.strip()]
        return value

    @field_validator("asset", mode="before")
    @classmethod
    def _asset_from_json(cls, value: Any) -> Any:
        # ``--input asset={"mission_wellbeing": "high"}`` arrives as a string.
        if isinstance(value, str):
            try:
                return json.loads(value)
            except ValueError:
                raise ValueError("asset must be a JSON object") from None
        return value

    @field_validator("cves")
    @classmethod
    def _cve_shape(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for raw in value:
            cve = raw.strip().upper()
            if not CVE_RE.match(cve):
                raise ValueError(f"not a CVE id: {raw[:40]!r}")
            if cve not in cleaned:
                cleaned.append(cve)
        return cleaned

    @field_validator("cpes")
    @classmethod
    def _cpe_shape(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for raw in value:
            cpe = raw.strip()
            parts = CPE_SPLIT.split(cpe)
            well_formed = (
                len(cpe) <= 300
                and cpe.isprintable()
                and len(parts) == 13
                and cpe.startswith("cpe:2.3:")
                and parts[2] in ("a", "o", "h")
                and parts[3] not in ("", "*")
                and parts[4] not in ("", "*")
            )
            if not well_formed:
                raise ValueError(f"not a CPE 2.3 string: {raw[:60]!r}")
            if cpe not in cleaned:
                cleaned.append(cpe)
        return cleaned


class ScoredItem(BaseModel):
    """One thing to score: an upstream finding or a CVE id given directly."""

    item_id: str
    kind: Literal["finding", "cve"]
    subject: str
    fingerprint: str | None = None
    tool: str | None = None
    rule_id: str | None = None
    severity: Severity | None = None
    cwe: str | None = None
    cves: list[str] = []
    dropped_cves: int = 0
    mission: MissionWellbeing | None = None


class ScoreObservation(BaseModel):
    """Everything ``analyse`` needs, read in ``collect`` so that ``analyse`` stays pure."""

    items: list[ScoredItem]
    records: dict[str, CveRecord]
    candidates: dict[str, list[CveCandidate]]
    intel_available: bool
    intel_problem: str | None = None
    intel_db: str | None = None
    intel_age_days: float | None = None
    stale_sources: list[str] = []
    truncated: int = 0
    epss_poc_threshold: float = 0.5


class ScoreTool(Tool[ScoreInput]):
    """Deterministic prioritisation of findings and CVEs. Passive: it reads local data only."""

    spec: ClassVar[ToolSpec] = ToolSpec(
        name="score",
        summary="Prioritise findings and CVEs with CVSS, KEV, EPSS and SSVC from the local intel snapshot.",
        tier=SafetyTier.PASSIVE,
        input_model=ScoreInput,
        consumes_findings=True,
    )
    RULE_ID: ClassVar[str] = "SCORE-SSVC"
    CANDIDATE_RULE_ID: ClassVar[str] = "SCORE-CANDIDATES"
    OUTCOME_ORDER: ClassVar[dict[str, int]] = {"Track": 0, "Track*": 1, "Attend": 2, "Act": 3}
    # Class-level CWEs MITRE discourages for mapping a vulnerability. When a CVE also lists a more
    # specific weakness (Log4Shell: CWE-502 beside CWE-20), the specific one names the finding.
    BROAD_CWES: ClassVar[frozenset[str]] = frozenset({
        "CWE-20", "CWE-200", "CWE-284", "CWE-664", "CWE-682", "CWE-691", "CWE-693", "CWE-703", "CWE-707",
        "CWE-710", "NVD-CWE-Other", "NVD-CWE-noinfo",
    })  # fmt: skip

    def __init__(self, defaults: RuleScoring | None = None, ssvc: SsvcTree | None = None) -> None:
        # Defaults given here win; otherwise the file named in settings is read at collect time.
        self._fixed_defaults = defaults is not None
        self.defaults = defaults or RuleScoring.load()
        self.ssvc = ssvc or SsvcTree.load()
        self.cvss = CvssScorer()

    # ---- collect: read the inputs and the local snapshot ----------------------------------------

    async def collect(self, inputs: ScoreInput, ctx: RunContext) -> RawObservation:
        findings = inputs.findings if inputs.findings is not None else ctx.findings_input
        if findings is None and not inputs.cves and not inputs.cpes:
            raise ConfigError("score needs findings (--findings FILE or --run ID), CVE ids (--cve) or CPE strings.")
        scoring = ctx.settings.scoring
        if scoring.rule_defaults is not None and not self._fixed_defaults:
            self.defaults = RuleScoring.load(scoring.rule_defaults)
        progress = ctx.progress
        items, truncated = self._items(findings, inputs)
        await progress.stage(
            f"score: {len(items)} items to score, {len(inputs.cpes)} CPEs to match",
            items=len(items),
            cpes=len(inputs.cpes),
        )
        if truncated:
            await progress.warning(f"score: only the first {MAX_ITEMS} items are scored; {truncated} were left out")
        if scoring.default_mission is not None:
            for item in items:
                item.mission = item.mission or MissionWellbeing(scoring.default_mission)
        observation = ScoreObservation(
            items=items,
            records={},
            candidates={},
            intel_available=False,
            truncated=truncated,
            epss_poc_threshold=scoring.epss_poc_threshold,
        )
        path = ctx.settings.intel_db
        try:
            store = IntelStore.open_readonly(path)
        except IntelUnavailable as exc:
            observation.intel_problem = str(exc)
            observation.records = {cve: self._unknown(cve, "no intel snapshot") for cve in self._all_cves(items)}
            await progress.warning(f"score: no usable intel snapshot ({exc}); every CVE stays unknown")
        else:
            await progress.stage(f"score: reading intel snapshot {Path(path).name}")
            try:
                await self._read_intel(
                    store, observation, inputs.cpes, ctx.settings.intel_max_age_days, progress=progress
                )
            finally:
                store.close()
            observation.intel_db = str(path)
        untrusted = {f"{item.item_id}:finding": title for item, title in self._titles(findings, items)}
        for item in items:
            for cve in item.cves:
                record = observation.records.get(cve)
                if record is not None and record.description is not None and record.description.value:
                    untrusted[f"{item.item_id}:{cve}:record"] = record.description.value
        return RawObservation(
            tool=self.spec.name,
            subject=SUBJECT,
            data=observation.model_dump(mode="json"),
            untrusted_strings=untrusted,
            collected_at=datetime.now(UTC),
        )

    def _items(self, findings: FindingSet | None, inputs: ScoreInput) -> tuple[list[ScoredItem], int]:
        """Turn the inputs into a stable, sorted list of items. Only structured fields are read."""
        items: list[ScoredItem] = []
        upstream = list(findings.findings) if findings is not None else []
        for finding in upstream:
            cves, dropped = self._valid_cves(finding.cves)
            cwe = (finding.cwe or "").strip().upper()
            items.append(
                ScoredItem(
                    item_id="",
                    kind="finding",
                    subject=finding.subject[:500],
                    fingerprint=finding.fingerprint[:64],
                    tool=finding.tool[:64],
                    rule_id=finding.rule_id[:120] if finding.rule_id else None,
                    severity=finding.severity,
                    cwe=cwe if CWE_SHAPE.fullmatch(cwe) else None,
                    cves=cves,
                    dropped_cves=dropped,
                    mission=inputs.asset.mission_for(finding.subject),
                )
            )
        for cve in inputs.cves:
            items.append(
                ScoredItem(item_id="", kind="cve", subject=cve, cves=[cve], mission=inputs.asset.mission_for(cve))
            )
        items.sort(key=lambda i: (i.kind, i.subject.casefold(), i.fingerprint or "", i.rule_id or ""))
        truncated = max(len(items) - MAX_ITEMS, 0)
        items = items[:MAX_ITEMS]
        for number, item in enumerate(items):
            item.item_id = f"s{number}"
        return items, truncated

    @staticmethod
    def _titles(findings: FindingSet | None, items: list[ScoredItem]) -> list[tuple[ScoredItem, str]]:
        """Upstream titles go to quarantine as untrusted text; they are never parsed for identifiers."""
        if findings is None:
            return []
        by_fingerprint = {f.fingerprint[:64]: f.title for f in findings.findings}
        return [(i, by_fingerprint[i.fingerprint]) for i in items if i.fingerprint in by_fingerprint]

    @staticmethod
    def _valid_cves(raw: list[str]) -> tuple[list[str], int]:
        """Keep well-formed CVE ids (deduplicated, capped); count the rest."""
        kept: list[str] = []
        dropped = 0
        for value in raw:
            cve = value.strip().upper() if isinstance(value, str) else ""
            if not CVE_RE.match(cve):
                dropped += 1
            elif cve not in kept and len(kept) < MAX_CVES_PER_FINDING:
                kept.append(cve)
        return kept, dropped

    @staticmethod
    def _all_cves(items: list[ScoredItem]) -> list[str]:
        return sorted({cve for item in items for cve in item.cves})

    @classmethod
    def _primary_cwe(cls, record: CveRecord) -> str | None:
        """The most specific CWE the snapshot lists for a CVE, falling back to a broad one."""
        values = [c.value for c in record.cwes]
        return next((v for v in values if v not in cls.BROAD_CWES), values[0] if values else None)

    @staticmethod
    def _unknown(cve: str, why: str) -> CveRecord:
        return CveRecord(cve_id=cve, known=False, warnings=[f"{why}: unknown, requires lookup"])

    async def _read_intel(
        self,
        store: IntelStore,
        obs: ScoreObservation,
        cpes: list[str],
        max_age: int,
        *,
        progress: ProgressReporter | None = None,
    ) -> None:
        progress = progress or ProgressReporter(None, "")
        service = EnrichmentService(store, max_age)
        obs.intel_available = True
        obs.stale_sources = service.stale_sources()
        if obs.stale_sources:
            await progress.warning("score: intel sources stale or missing: " + ", ".join(obs.stale_sources))
        snapshots = store.snapshots()
        if snapshots:
            oldest = min(snap.fetched_at for snap in snapshots.values())
            obs.intel_age_days = round(max((store.now() - oldest).total_seconds() / 86400, 0.0), 2)
        all_cves = self._all_cves(obs.items)
        try:
            records: dict[str, CveRecord] = {}
            async with (
                progress.task("findings", len(obs.items), "findings") as scored,
                progress.task("intel lookups", len(all_cves), "CVEs") as lookups,
            ):
                # Each CVE is looked up once, item by item, so both counts move as the work does.
                for item in obs.items:
                    for cve in item.cves:
                        if cve not in records:
                            records[cve] = service.enrich(cve)
                            await lookups.advance(item=cve)
                    await scored.advance(item=self._label(item))
                await lookups.done(f"{sum(r.known for r in records.values())} known")
            obs.records = {cve: records[cve] for cve in all_cves}
            matcher = CpeMatcher(store)
            candidates: dict[str, list[CveCandidate]] = {}
            async with progress.task("CPE matches", len(cpes), "CPEs") as matched:
                for cpe in cpes:
                    candidates[cpe] = matcher.match(cpe)[:MAX_CANDIDATES_PER_CPE]
                    await matched.advance(item=cpe)
            obs.candidates = candidates
        # A damaged snapshot must read as "unknown", never crash the run.
        except (sqlite3.Error, IntelUnavailable, OSError, ValueError, KeyError, TypeError) as exc:
            obs.intel_available = False
            obs.intel_problem = f"intel snapshot could not be read ({type(exc).__name__})"
            obs.records = {cve: self._unknown(cve, "intel snapshot unreadable") for cve in self._all_cves(obs.items)}
            obs.candidates = {}
            await progress.warning(f"score: {obs.intel_problem}; every CVE stays unknown")

    @staticmethod
    def _label(item: ScoredItem) -> str:
        """What a progress line shows for an item: the tool and rule, or the CVE id; never a subject."""
        if item.kind == "cve":
            return item.subject
        return f"{item.tool or 'finding'}:{item.rule_id or item.item_id}"

    # ---- analyse: pure scoring ------------------------------------------------------------------

    def analyse(self, raw: RawObservation) -> DeterministicReport:
        obs = ScoreObservation.model_validate(raw.data)
        report = DeterministicReport(tool=self.spec.name, subject=raw.subject, facts=[], findings=[])
        report.facts.append(
            Fact(
                fact_id="intel:age",
                kind="intel_age",
                subject=raw.subject,
                value={
                    "available": obs.intel_available,
                    "age_days": obs.intel_age_days,
                    "stale_or_missing_sources": obs.stale_sources,
                },
                source="intel",
            )
        )
        if not obs.intel_available:
            report.warnings.append(f"No usable intel snapshot ({obs.intel_problem}); run 'gva intel update'.")
            report.checks_skipped.append("intel enrichment (KEV, EPSS, NVD, ExploitDB)")
        elif obs.stale_sources:
            report.warnings.append(
                "Intel sources stale or never downloaded: " + ", ".join(obs.stale_sources) + "; run 'gva intel update'."
            )
            report.checks_skipped.append("fresh intel for " + ", ".join(obs.stale_sources))
        if obs.truncated:
            report.warnings.append(f"Only the first {MAX_ITEMS} items were scored; {obs.truncated} were left out.")
        for item in obs.items:
            self._score_item(item, obs, report)
        for number, (cpe, candidates) in enumerate(sorted(obs.candidates.items())):
            self._report_candidates(f"c{number}", cpe, candidates, report)
        report.coverage = self.coverage(obs, report)
        return report

    @staticmethod
    def coverage(obs: ScoreObservation, report: DeterministicReport) -> Coverage:
        """Findings and CVEs received, the tools they came from, intel lookups and how many were scored."""
        findings = [i for i in obs.items if i.kind == "finding"]
        cves = [i for i in obs.items if i.kind == "cve"]
        sources: dict[str, int] = {}
        for item in findings:
            sources[item.tool or "unknown"] = sources.get(item.tool or "unknown", 0) + 1
        all_cves = sorted({cve for item in obs.items for cve in item.cves})
        known = sum(1 for cve in all_cves if (r := obs.records.get(cve)) is not None and r.known)
        scored = sum(1 for f in report.findings if f.rule_id == ScoreTool.RULE_ID)
        if obs.intel_available:
            intel = f"local snapshot ({obs.intel_age_days} days old)" if obs.intel_age_days is not None else "local"
            if obs.stale_sources:
                intel += f"; stale or missing: {words.names(obs.stale_sources)}"
        else:
            intel = "not available; every CVE stays unknown"
        items = [
            words.item("findings received", words.count(len(findings) + obs.truncated)
                       + (f" ({words.count(obs.truncated)} over the limit, not scored)" if obs.truncated else "")),
            words.item("sources", words.mix(sources) if sources else "none"),
            words.item("CVE ids given directly", words.count(len(cves))),
            words.item("CPE strings matched", words.count(len(obs.candidates))),
            words.item("intel", intel),
            words.item("CVE lookups", f"{words.count(len(all_cves))} ({words.count(known)} known to the snapshot)"),
            words.item("items scored", f"{words.count(scored)} of {words.count(len(obs.items))}"),
        ]  # fmt: skip
        summary = (
            f"Received {words.plural(len(findings) + obs.truncated, 'finding')} from "
            f"{words.plural(len(sources), 'tool')} and {words.plural(len(cves), 'CVE id')}; looked up "
            f"{words.plural(len(all_cves), 'CVE')} ({words.count(known)} known) and scored {words.count(scored)}."
        )
        empty = None if obs.items or obs.candidates else "there was nothing to score"
        return Coverage(summary=summary, items=items, empty_reason=empty)

    def _score_item(self, item: ScoredItem, obs: ScoreObservation, report: DeterministicReport) -> None:
        refs = ["intel:age"]
        if item.kind == "finding":
            fact_id = f"{item.item_id}:finding"
            report.facts.append(
                Fact(
                    fact_id=fact_id,
                    kind="upstream_finding",
                    subject=item.subject,
                    value={
                        "fingerprint": item.fingerprint,
                        "tool": item.tool,
                        "rule_id": item.rule_id,
                        "severity": item.severity.name if item.severity is not None else None,
                        "cwe": item.cwe,
                    },
                    source=item.tool or "findings",
                    raw_span=fact_id,
                )
            )
            refs.append(fact_id)
        if item.dropped_cves:
            report.warnings.append(f"{item.subject}: {item.dropped_cves} malformed CVE id(s) ignored.")

        scored: list[tuple[SsvcDecision, str, list[str]]] = []
        for cve in item.cves:
            record = obs.records.get(cve) or self._unknown(cve, "not looked up")
            cve_refs = self._cve_facts(item, record, report)
            refs.extend(cve_refs)
            decision = self._decide_for_cve(item, record, obs.epss_poc_threshold)
            if decision is not None:
                scored.append((decision, cve, cve_refs))

        if scored:
            decision, chosen, _ = max(scored, key=lambda s: (self.OUTCOME_ORDER[s[0].outcome], s[1]))
            known = [cve for cve in item.cves if obs.records.get(cve) is not None and obs.records[cve].known]
            chosen_record = obs.records.get(chosen)
            cwe = self._primary_cwe(chosen_record) if chosen_record is not None else None
            self._emit(item, decision, refs, report, cwe=cwe or item.cwe, cves=known, basis=f"evidence for {chosen}")
        elif item.kind == "finding":
            decision, cwe = self._decide_from_defaults(item, report, refs)
            self._emit(item, decision, refs, report, cwe=cwe, cves=[], basis="rule defaults")
        else:
            report.warnings.append(f"{item.subject}: unknown, requires lookup; not scored (no guess is made).")

    def _cve_facts(self, item: ScoredItem, record: CveRecord, report: DeterministicReport) -> list[str]:
        """Facts for one CVE: every signal side by side, each with its source and snapshot date."""
        base = f"{item.item_id}:{record.cve_id}"
        facts: list[Fact] = []

        def add(suffix: str, kind: str, value: Any, source: str, span: bool = False) -> None:
            fact_id = f"{base}:{suffix}"
            facts.append(
                Fact(
                    fact_id=fact_id,
                    kind=kind,
                    subject=item.subject,
                    value=value,
                    source=source,
                    raw_span=fact_id if span else None,
                )
            )

        def when(stamp: datetime | None) -> str | None:
            return stamp.isoformat() if stamp else None

        if not record.known:
            add("unknown", "unknown_cve", {"cve_id": record.cve_id, "status": "unknown, requires lookup"}, "intel")
            for warning in record.warnings:
                message = f"{record.cve_id}: {warning}"
                if message not in report.warnings:
                    report.warnings.append(message)
        else:
            published = record.published.value if record.published else None
            add("record", "cve", {"cve_id": record.cve_id, "published": published}, "nvd", span=True)
        if record.cvss is not None:
            cvss = {**record.cvss.value.model_dump(mode="json"), "basis": record.cvss.source}
            add("cvss", "cvss", {**cvss, "snapshot": when(record.cvss.snapshot_date)}, "nvd")
        kev = record.kev
        listed = {"listed": kev.value if kev else None, "snapshot": when(kev.snapshot_date) if kev else None}
        add("kev", "kev", listed, "cisa-kev")
        epss = record.epss
        add(
            "epss",
            "epss",
            {
                "probability": epss.value if epss else None,
                "percentile": record.epss_percentile,
                "score_date": record.epss_date,
                "snapshot": when(epss.snapshot_date) if epss else None,
            },
            "epss",
        )
        if record.cwes:
            add("cwe", "cwe", [c.value for c in record.cwes], "nvd")
        if record.exploit_refs:
            add("exploit_ref", "exploit_ref", [e.value for e in record.exploit_refs], "exploitdb")
        if record.attack:
            add("attack", "attack_mapping", [m.model_dump(mode="json") for m in record.attack], "ctid")
        report.facts.extend(facts)
        return [f.fact_id for f in facts]

    def _decide_for_cve(self, item: ScoredItem, record: CveRecord, epss_poc_threshold: float) -> SsvcDecision | None:
        """SSVC from evidence. An unknown CVE is not scored unless KEV lists it."""
        kev = record.kev.value if record.kev else None
        if not record.known and not kev:
            return None
        epss = record.epss.value if record.epss else None
        exploitation, why = self.ssvc.derive_exploitation(kev, len(record.exploit_refs), epss, epss_poc_threshold)
        has_exploit_data = kev is not None or epss is not None or bool(record.exploit_refs)
        known: dict[str, Any] = {
            "exploitation": exploitation if has_exploit_data else None,
            "mission_wellbeing": item.mission,
        }
        rationale = [f"exploitation: {why}"]
        vector = self._vector(record.cvss.value.vector) if record.cvss else None
        if vector is not None:
            known["technical_impact"] = self.ssvc.technical_impact_from_vector(vector)
            known["automatable"] = self.ssvc.automatable_from_vector(vector)
            rationale.append(f"technical impact and automatable from the CVSS vector {vector.text}")
        decision = self.ssvc.decide(self.ssvc.conservative_inputs(**known))
        decision.rationale.extend(rationale)
        return decision

    def _decide_from_defaults(
        self, item: ScoredItem, report: DeterministicReport, refs: list[str]
    ) -> tuple[SsvcDecision, str | None]:
        """SSVC for a finding without a usable CVE, from the rule defaults table. Nothing here is evidence."""
        defaults = self.defaults.lookup(item.rule_id, item.cwe)
        vector = self._vector(defaults.cvss4_vector) if defaults.cvss4_vector else None
        if vector is not None:
            fact_id = f"{item.item_id}:cvss_default"
            result = self.cvss.v4.score(vector)
            report.facts.append(
                Fact(
                    fact_id=fact_id,
                    kind="cvss",
                    subject=item.subject,
                    value={**result.model_dump(mode="json"), "basis": f"{defaults.origins['cvss4_vector']} default"},
                    source="gva rule defaults",
                )
            )
            refs.append(fact_id)
        technical = defaults.technical_impact or (
            self.ssvc.technical_impact_from_vector(vector) if vector is not None else None
        )
        automatable = defaults.automatable or (
            self.ssvc.automatable_from_vector(vector) if vector is not None else None
        )
        inputs = self.ssvc.conservative_inputs(
            exploitation=defaults.exploitation,
            automatable=automatable,
            technical_impact=technical,
            mission_wellbeing=item.mission,
        )
        # Values from the defaults table are not evidence either, so they are listed as assumed too.
        defaulted = {name for name in ("exploitation", "automatable", "technical_impact") if name not in inputs.assumed}
        order = ("exploitation", "automatable", "technical_impact", "mission_wellbeing")
        assumed = [name for name in order if name in inputs.assumed or name in defaulted]
        decision = self.ssvc.decide(inputs.model_copy(update={"assumed": assumed}))
        where = ", ".join(f"{name} from {level} defaults" for name, level in sorted(defaults.origins.items()))
        decision.rationale.append(f"no CVE evidence; {where or 'no defaults matched, conservative guesses only'}")
        return decision, defaults.cwe

    def _vector(self, text: str) -> CvssVector | None:
        try:
            return CvssVector.parse(text)
        except ValueError:
            return None

    def _emit(
        self,
        item: ScoredItem,
        decision: SsvcDecision,
        refs: list[str],
        report: DeterministicReport,
        *,
        cwe: str | None,
        cves: list[str],
        basis: str,
    ) -> None:
        """Write the SSVC fact and the finding. The finding's own severity is a floor, never lowered."""
        ssvc_id = f"{item.item_id}:ssvc"
        inputs: SsvcInputs = decision.inputs
        report.facts.append(
            Fact(
                fact_id=ssvc_id,
                kind="ssvc_input",
                subject=item.subject,
                value={
                    "exploitation": inputs.exploitation.value,
                    "automatable": inputs.automatable.value,
                    "technical_impact": inputs.technical_impact.value,
                    "mission_wellbeing": inputs.mission_wellbeing.value,
                    "assumed": list(inputs.assumed),
                    "outcome": decision.outcome,
                    "basis": basis,
                },
                source="ssvc (cisa decision table)",
            )
        )
        severity = decision.severity
        notes = list(decision.rationale)
        if item.severity is not None and item.severity > severity:
            notes.append(f"kept the finding's own severity {item.severity.name}; scoring never lowers it")
            severity = item.severity
        if inputs.assumed:
            notes.append("assumed, not evidence: " + ", ".join(inputs.assumed))
        label = (item.rule_id or item.subject) if item.kind == "finding" else item.subject
        report.findings.append(
            DetFinding(
                rule_id=self.RULE_ID,
                rule_source="gva",
                rule_version="1",
                title=f"SSVC {decision.outcome}: {label}"[:200],
                description="\n".join(notes),
                severity=severity,
                subject=item.subject,
                fact_refs=[*refs, ssvc_id],
                rule_confidence=max(0.3, round(0.95 - 0.15 * len(inputs.assumed), 2)),
                cwe=cwe,
                cves=cves,
                remediation="Prioritise by the SSVC outcome; check the assumed inputs against your environment.",
            )
        )

    def _report_candidates(
        self, prefix: str, cpe: str, candidates: list[CveCandidate], report: DeterministicReport
    ) -> None:
        """CPE candidates are hints with a confidence; they never become confirmed vulnerabilities."""
        refs: list[str] = []
        for candidate in candidates:
            fact_id = f"{prefix}:{candidate.cve_id}"
            report.facts.append(
                Fact(
                    fact_id=fact_id,
                    kind="candidate_cve",
                    subject=cpe,
                    value={
                        "cpe": cpe,
                        "cve_id": candidate.cve_id,
                        "confidence": candidate.confidence,
                        "reasons": list(candidate.reasons),
                    },
                    source="nvd cpe ranges",
                )
            )
            refs.append(fact_id)
        if not refs:
            report.warnings.append(f"{cpe}: no CVE candidates in the local snapshot.")
            return
        best = max(c.confidence for c in candidates)
        report.findings.append(
            DetFinding(
                rule_id=self.CANDIDATE_RULE_ID,
                rule_source="gva",
                rule_version="1",
                title=f"{len(refs)} candidate CVE(s) by version match, not confirmed",
                description="Version-range matches are hints: backported fixes and configuration often make them "
                "false positives. Confirm before treating any of them as present.",
                severity=Severity.INFO,
                subject=cpe,
                fact_refs=refs,
                rule_confidence=min(best, 0.5),
                cves=[],
            )
        )

    # ---- LLM-facing hooks ----------------------------------------------------------------------

    def llm_tools(self, report: DeterministicReport, raw: RawObservation) -> list[AgentTool[Any]]:
        """One read-only helper: render and validate a detection rule from a typed draft (3 calls per run)."""
        from pydantic_ai import Tool as AgentTool

        data = raw.data if isinstance(raw.data, dict) else {}
        db = data.get("intel_db")
        drafter = RuleDrafter(Path(db) if isinstance(db, str) else None)
        return [
            AgentTool(
                drafter.draft_rule,
                takes_ctx=False,
                name="draft_rule",
                description=(
                    "Render a Sigma, Suricata or YARA rule from a JSON draft and validate it. "
                    "kind is sigma, suricata or yara; draft_json holds only the draft fields. "
                    "Returns the rule text and how far validation got. At most 3 calls."
                ),
            )
        ]

    def recheck(self, claim: Claim, report: DeterministicReport, raw: RawObservation) -> VerificationStatus | None:
        """A model cannot change a score: anything it claims about one is at best unverifiable."""
        return VerificationStatus.UNVERIFIABLE

    def instructions(self) -> str:
        return (
            "You are explaining deterministic prioritisation results. Every CVSS score, SSVC outcome, KEV and "
            "EPSS value and every identifier comes from the facts; never state a CVE, CWE, CPE or ATT&CK id, a "
            "score, a probability or a count that is not in a fact. KEV and EPSS are separate signals: show them "
            "side by side, never combine them. Values listed as assumed are not evidence; say so. You may explain "
            "why an item matters and suggest what to check, and you may draft a detection rule with draft_rule."
        )
