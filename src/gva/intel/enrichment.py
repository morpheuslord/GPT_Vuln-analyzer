"""Everything GVA knows about a CVE or a product version, read from the local snapshots.

``EnrichmentService`` answers "what do the snapshots say about this CVE", keeping the source and
snapshot date of every field. ``CpeMatcher`` turns a CPE string into CVE *candidates*, each with a
match confidence, because a version-range hit is a hint and never a verdict. Nothing here ever
guesses: an id the snapshots do not know comes back as unknown, with a warning.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Generic, TypeVar

from packaging.version import InvalidVersion, Version
from pydantic import BaseModel

from gva.errors import IntelUnavailable
from gva.intel.cvss import CvssResult, CvssScorer
from gva.intel.feeds import FEED_CLASSES
from gva.intel.feeds.kev import CVE_RE
from gva.intel.store import IntelStore, Snapshot

T = TypeVar("T")
MAX_CANDIDATES = 200
CPE_SPLIT = re.compile(r"(?<!\\):")
NUMERIC_PREFIX = re.compile(r"[0-9]+(?:\.[0-9]+)*(?:[-.]?(?:a|b|rc|alpha|beta|dev)[0-9]*)?", re.IGNORECASE)
BACKPORT_MARKS = re.compile(r"(~|\+[a-z]|ubuntu|deb[0-9]|\.el[0-9]|\.fc[0-9]|-[0-9]+$)", re.IGNORECASE)
UNSPECIFIED = {"", "*", "-", "x"}


class Sourced(BaseModel, Generic[T]):
    """A value together with where it came from."""

    value: T
    source: str
    snapshot_date: datetime | None = None


class AttackMapping(BaseModel):
    """A CTID CVE to ATT&CK mapping. ``verified`` is False when the technique is not in the ATT&CK snapshot."""

    technique_id: str
    mapping_type: str
    verified: bool
    source: str = "ctid"


class CveRecord(BaseModel):
    cve_id: str
    known: bool
    published: Sourced[str] | None = None
    description: Sourced[str] | None = None
    cvss: Sourced[CvssResult] | None = None
    kev: Sourced[bool] | None = None
    epss: Sourced[float] | None = None
    epss_percentile: float | None = None
    epss_date: str | None = None
    cwes: list[Sourced[str]] = []
    attack: list[AttackMapping] = []
    exploit_refs: list[Sourced[str]] = []
    osv_fixed: list[Sourced[str]] = []
    warnings: list[str] = []


class CveCandidate(BaseModel):
    cve_id: str
    confidence: float
    reasons: list[str]


class EnrichmentService:
    """Reads the intel database and assembles a ``CveRecord`` with provenance."""

    def __init__(self, store: IntelStore, max_age_days: int = 7) -> None:
        self.store = store
        self.max_age_days = max_age_days
        self.scorer = CvssScorer()
        self._attack_ids: set[str] | None = None

    @property
    def attack_ids(self) -> set[str]:
        """Every ATT&CK technique in the snapshot, read once per service."""
        if self._attack_ids is None:
            self._attack_ids = {r[0] for r in self._rows("SELECT id FROM attack")}
        return self._attack_ids

    def _rows(self, sql: str, *args: object) -> list[tuple]:  # type: ignore[type-arg]
        return list(self.store.conn.execute(sql, args))

    def _when(self, source: str) -> datetime | None:
        snap = self.store.snapshot(source)
        return snap.fetched_at if snap else None

    def enrich(self, cve_id: str) -> CveRecord:
        """Look a CVE up. Malformed ids and unknown CVEs return ``known=False`` and never raise."""
        clean = cve_id.strip().upper() if isinstance(cve_id, str) else ""
        if not CVE_RE.match(clean):
            warning = "malformed CVE id: unknown, requires lookup"
            return CveRecord(cve_id=str(cve_id)[:64], known=False, warnings=[warning])
        record = CveRecord(cve_id=clean, known=False)
        row = self._rows("SELECT published, cvss_vector, description FROM cve WHERE id=?", clean)
        if row:
            record.known = True
            published, vector, description = row[0]
            when = self._when("nvd")
            record.published = Sourced(value=published or "", source="nvd", snapshot_date=when)
            record.description = Sourced(value=description or "", source="nvd", snapshot_date=when)
            self._add_cvss(record, vector, when)
        else:
            record.warnings.append("unknown, requires lookup: CVE is not in the local NVD snapshot")
        self._add_signals(record)
        return record

    def _add_cvss(self, record: CveRecord, vector: str | None, when: datetime | None) -> None:
        if not vector:
            record.warnings.append("no CVSS vector in the snapshot")
            return
        try:
            result = self.scorer.score(vector)
        except ValueError:
            record.warnings.append("snapshot CVSS vector could not be parsed")
            return
        record.cvss = Sourced(value=result, source="nvd vector, scored locally", snapshot_date=when)
        stated = self._rows("SELECT cvss_score FROM cve_meta WHERE id=?", record.cve_id)
        if stated and stated[0][0] is not None and abs(stated[0][0] - result.base) > 0.05:
            record.warnings.append(f"NVD states {stated[0][0]} but the vector computes to {result.base}")

    def _add_signals(self, record: CveRecord) -> None:
        cid = record.cve_id
        if self.store.snapshot("kev"):
            present = bool(self._rows("SELECT 1 FROM kev WHERE id=?", cid))
            record.kev = Sourced(value=present, source="cisa-kev", snapshot_date=self._when("kev"))
        epss = self._rows("SELECT score, percentile, date FROM epss WHERE id=?", cid)
        if epss:
            record.epss = Sourced(value=epss[0][0], source="epss", snapshot_date=self._when("epss"))
            record.epss_percentile, record.epss_date = epss[0][1], epss[0][2]
        when = self._when("nvd")
        cwe_rows = self._rows("SELECT DISTINCT cwe_id FROM cve_cwe WHERE cve_id=? ORDER BY cwe_id", cid)
        record.cwes = [Sourced(value=r[0], source="nvd", snapshot_date=when) for r in cwe_rows]
        record.attack = [
            AttackMapping(technique_id=t, mapping_type=m or "", verified=t in self.attack_ids)
            for t, m in self._rows("SELECT technique_id, mapping_type FROM attack_cve WHERE cve_id=? ORDER BY 1", cid)
        ]
        edb = self._when("exploitdb")
        record.exploit_refs = [
            Sourced(value=f"EDB-{r[0]}", source="exploitdb", snapshot_date=edb)
            for r in self._rows("SELECT DISTINCT edb_id FROM exploitdb WHERE cve_id=? ORDER BY 1", cid)
        ]
        osv_when = self._when("osv")
        fixed = self._rows(
            "SELECT DISTINCT a.package, a.fixed FROM osv o JOIN osv_affected a ON a.osv_id = o.id "
            "WHERE o.aliases_json LIKE ? AND a.fixed IS NOT NULL ORDER BY 1, 2",
            f'%"{cid}"%',
        )
        record.osv_fixed = [Sourced(value=f"{p}>={v}", source="osv", snapshot_date=osv_when) for p, v in fixed]

    def stale_sources(self) -> list[str]:
        """Sources never downloaded or older than ``max_age_days``."""
        snaps: dict[str, Snapshot] = self.store.snapshots()
        now = self.store.now()
        return [
            name
            for name in FEED_CLASSES
            if name not in snaps or (now - snaps[name].fetched_at).total_seconds() / 86400 > self.max_age_days
        ]

    def fixed_versions(self, package: str, ecosystem: str) -> list[str]:
        """Versions where OSV says a package was fixed."""
        rows = self._rows(
            "SELECT DISTINCT fixed FROM osv_affected WHERE package=? AND ecosystem=? AND fixed IS NOT NULL ORDER BY 1",
            package.lower(),
            ecosystem,
        )
        return [r[0] for r in rows]


class CpeMatcher:
    """Version to CVE candidates. Confidence reflects how sure the match is, never certainty.

    ``match`` returns objects with ``cve_id`` and ``confidence``, which is the ``CpeIndex``
    protocol the nmap tool accepts.
    """

    def __init__(self, store: IntelStore) -> None:
        self.store = store

    @classmethod
    def from_path(cls, path: Path) -> CpeMatcher | None:
        """A matcher over an existing intel database opened read-only, or None when there is none usable."""
        try:
            return cls(IntelStore.open_readonly(path))
        except IntelUnavailable:
            return None

    # ---- version handling ------------------------------------------------------------

    @staticmethod
    def clean_version(raw: str) -> tuple[str | None, bool]:
        """Strip epochs and distro suffixes. Returns (comparable version or None, may-be-backported)."""
        text = str(raw)[:100].strip()
        text = re.sub(r"^[0-9]+\\?:", "", text)
        backport = bool(BACKPORT_MARKS.search(text))
        found = NUMERIC_PREFIX.match(text)
        return (found.group(0) if found else None), backport

    @staticmethod
    def _compare_key(version: str) -> Version | tuple[int, ...]:
        try:
            return Version(version)
        except InvalidVersion:
            return tuple(int(p) for p in re.findall(r"[0-9]+", version.split("-")[0])[:10])

    def _cmp(self, left: str, right: str) -> int | None:
        a, b = self._compare_key(left), self._compare_key(right)
        try:
            return (a > b) - (a < b)  # type: ignore[operator]
        except TypeError:
            return None

    def _in_range(self, version: str, row: tuple) -> bool | None:  # type: ignore[type-arg]
        """True or False when the version is inside the stored bounds, None when a bound cannot be compared."""
        start_incl, start_excl, end_incl, end_excl = row
        checks: tuple[tuple[str | None, Callable[[int], bool]], ...] = (
            (start_incl, lambda c: c >= 0),
            (start_excl, lambda c: c > 0),
            (end_incl, lambda c: c <= 0),
            (end_excl, lambda c: c < 0),
        )
        for bound, ok in checks:
            if not bound:
                continue
            cleaned, _ = self.clean_version(bound)
            result = self._cmp(version, cleaned) if cleaned else None
            if result is None:
                return None
            if not ok(result):
                return False
        return True

    # ---- matching ------------------------------------------------------------------------

    @staticmethod
    def _escape_like(text: str) -> str:
        return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

    def match(self, cpe: str) -> list[CveCandidate]:
        """Candidates for a CPE 2.3 string, best first, at most 200. Malformed input gives an empty list."""
        parts = CPE_SPLIT.split(cpe[:300]) if isinstance(cpe, str) else []
        if len(parts) != 13 or parts[0] != "cpe" or parts[1] != "2.3" or not parts[3] or not parts[4]:
            return []
        vendor, product, version = parts[3].lower(), parts[4].lower(), parts[5].strip()
        wanted_clean, backport = (None, False)
        if version not in UNSPECIFIED:
            wanted_clean, backport = self.clean_version(version)
            if wanted_clean is None:
                return []
        pattern = f"cpe:2.3:_:{self._escape_like(vendor)}:{self._escape_like(product)}:%"
        try:
            rows = self.store.conn.execute(
                "SELECT cve_id, criteria, start_incl, start_excl, end_incl, end_excl FROM cve_cpe "
                "WHERE vulnerable=1 AND criteria LIKE ? ESCAPE '\\'",
                (pattern,),
            ).fetchall()
        except sqlite3.Error:
            # Candidates are hints; a damaged or locked snapshot means "none found", never a crashed scan.
            return []
        best: dict[str, CveCandidate] = {}
        for cve_id, criteria, *bounds in rows:
            stored = CPE_SPLIT.split(criteria)
            if len(stored) != 13 or stored[3].lower() != vendor or stored[4].lower() != product:
                continue
            found = self._judge(stored[5], tuple(bounds), wanted_clean, backport)
            if found and (cve_id not in best or found[0] > best[cve_id].confidence):
                best[cve_id] = CveCandidate(cve_id=cve_id, confidence=found[0], reasons=found[1])
        ordered = sorted(best.values(), key=lambda c: (-c.confidence, c.cve_id))
        return ordered[:MAX_CANDIDATES]

    def _judge(
        self,
        stored_version: str,
        bounds: tuple,  # type: ignore[type-arg]
        wanted: str | None,
        backport: bool,
    ) -> tuple[float, list[str]] | None:
        if stored_version == "-":
            return None
        has_bounds = any(bounds)
        if wanted is None:
            return 0.2, ["product matches, version unknown"]
        if stored_version not in ("*", ""):
            cleaned, _ = self.clean_version(stored_version)
            if cleaned is None:
                return None
            same = self._cmp(wanted, cleaned)
            if same != 0:
                return None
            confidence, reasons = 0.9, ["exact version listed"]
        elif has_bounds:
            inside = self._in_range(wanted, bounds)
            if inside is None:
                confidence, reasons = 0.3, ["unparsed version bound: could not compare"]
            elif not inside:
                return None
            else:
                confidence, reasons = 0.9, ["version inside the affected range"]
        else:
            confidence, reasons = 0.4, ["entry applies to every version of the product"]
        if backport:
            confidence = max(round(confidence - 0.2, 2), 0.05)
            reasons.append("possible backport: distro-patched builds keep the upstream version")
        return confidence, reasons
