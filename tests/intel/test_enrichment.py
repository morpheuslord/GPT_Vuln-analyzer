"""EnrichmentService: provenance, unknowns and staleness."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from gva.intel.enrichment import EnrichmentService
from gva.intel.feeds import FEED_CLASSES
from gva.intel.store import IntelStore


def test_enrich_known_cve_all_fields_with_provenance(loaded_store: IntelStore) -> None:
    rec = EnrichmentService(loaded_store).enrich("CVE-2021-44228")
    assert rec.known and rec.description is not None and rec.description.source == "nvd"
    assert rec.cvss is not None and rec.cvss.value.base == 10.0 and rec.cvss.snapshot_date is not None
    assert [c.value for c in rec.cwes] == ["CWE-20", "CWE-502"]
    assert [e.value for e in rec.exploit_refs] == ["EDB-50592"]
    assert rec.osv_fixed and rec.osv_fixed[0].value == "org.apache.logging.log4j:log4j-core>=2.15.0"
    assert rec.warnings == []


def test_enrich_flags_nvd_score_mismatch(loaded_store: IntelStore) -> None:
    loaded_store.conn.execute("UPDATE cve_meta SET cvss_score=3.0 WHERE id='CVE-2021-44228'")
    rec = EnrichmentService(loaded_store).enrich("CVE-2021-44228")
    assert any("computes to 10.0" in w for w in rec.warnings)


def test_kev_true_and_epss_shown_side_by_side(loaded_store: IntelStore) -> None:
    rec = EnrichmentService(loaded_store).enrich("CVE-2021-44228")
    assert rec.kev is not None and rec.kev.value is True
    assert rec.epss is not None and rec.epss.value == 0.97565
    assert rec.epss_percentile == 0.9999 and rec.epss_date == "2026-12-15T00:00:00Z"
    other = EnrichmentService(loaded_store).enrich("CVE-2022-0001")
    assert other.kev is not None and other.kev.value is False and other.epss is None


def test_unknown_cve_requires_lookup(loaded_store: IntelStore) -> None:
    rec = EnrichmentService(loaded_store).enrich("CVE-2099-12345")
    assert not rec.known and rec.cvss is None and any("requires lookup" in w for w in rec.warnings)


def test_kev_listed_cve_missing_from_nvd_still_shows_kev(loaded_store: IntelStore) -> None:
    loaded_store.conn.execute("INSERT INTO kev VALUES('CVE-2099-0001', 'x')")
    rec = EnrichmentService(loaded_store).enrich("CVE-2099-0001")
    assert not rec.known and rec.kev is not None and rec.kev.value is True


def test_malformed_cve_ids(loaded_store: IntelStore) -> None:
    svc = EnrichmentService(loaded_store)
    assert svc.enrich(" cve-2021-44228 ").known
    for bad in ("", "CVE-2021-44228; DROP TABLE cve", "x" * 5000, "CVE-21-1", "' OR 1=1 --", None, 42):
        rec = svc.enrich(bad)  # type: ignore[arg-type]
        assert not rec.known and len(rec.cve_id) <= 64 and rec.warnings
    assert loaded_store.conn.execute("SELECT COUNT(*) FROM cve").fetchone()[0] == 3


def test_empty_store_all_unknown_with_warning(tmp_path: Path) -> None:
    store = IntelStore.open(tmp_path / "empty.db")
    svc = EnrichmentService(store)
    rec = svc.enrich("CVE-2021-44228")
    assert not rec.known and rec.kev is None and rec.epss is None and rec.warnings
    assert set(svc.stale_sources()) == set(FEED_CLASSES)


def test_stale_sources_listed(loaded_store: IntelStore) -> None:
    svc = EnrichmentService(loaded_store, max_age_days=7)
    assert svc.stale_sources() == []
    snap = loaded_store.snapshot("epss")
    assert snap is not None
    old = snap.model_copy(update={"fetched_at": datetime.now(UTC) - timedelta(days=30)})
    with loaded_store.transaction():
        loaded_store.record_snapshot("epss", old)
    assert svc.stale_sources() == ["epss"]


def test_ctid_technique_missing_from_attack_flagged_unverified(loaded_store: IntelStore) -> None:
    rec = EnrichmentService(loaded_store).enrich("CVE-2021-44228")
    verified = {m.technique_id: m.verified for m in rec.attack}
    assert verified == {"T1190": True, "T9999": False}


def test_fixed_versions_lookup(loaded_store: IntelStore) -> None:
    svc = EnrichmentService(loaded_store)
    assert svc.fixed_versions("org.apache.logging.log4j:log4j-core", "Maven") == ["2.15.0"]
    assert svc.fixed_versions("nothing", "Maven") == []
    assert svc.fixed_versions("ORG.APACHE.LOGGING.LOG4J:LOG4J-CORE", "PyPI") == []
