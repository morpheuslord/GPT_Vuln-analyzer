from types import SimpleNamespace

import pytest

from gva.tools.nmap.matcher import CONFIDENCE_CAP, MAX_CANDIDATES, CandidateMatcher
from gva.tools.nmap.models import ServiceFinding


class FakeIntel:
    def __init__(self, known=None, kev=(), epss=None):
        self.known, self._kev, self._epss = known, set(kev), epss or {}

    def has_cve(self, cve_id):
        return self.known is None or cve_id in self.known

    def kev(self, cve_id):
        return cve_id in self._kev

    def epss(self, cve_id):
        return self._epss.get(cve_id)


class FakeIndex:
    def __init__(self, items):
        self.items, self.queries = items, []

    def match(self, cpe):
        self.queries.append(cpe)
        return self.items


def svc(cpe=("cpe:/a:apache:http_server:2.4.18",), version="2.4.18", extrainfo="", product="Apache httpd"):
    return ServiceFinding(
        host="10.0.0.5",
        port=80,
        protocol="tcp",
        state="open",
        product=product,
        version=version,
        extrainfo=extrainfo,
        cpe=list(cpe),
    )


def item(cve, conf=0.9):
    return SimpleNamespace(cve_id=cve, confidence=conf)


def test_exact_cpe_candidate_has_bounded_confidence():
    got = CandidateMatcher(FakeIntel(), FakeIndex([item("CVE-2021-41773")])).match(svc())
    assert got[0].match_basis == "cpe_exact" and 0 < got[0].confidence <= CONFIDENCE_CAP
    assert got[0].cpe.startswith("cpe:2.3:a:apache:http_server:2.4.18")


def test_wildcard_source_confidence_is_range_and_lower():
    got = CandidateMatcher(FakeIntel(), FakeIndex([item("CVE-2021-41773", 0.4)])).match(svc())
    assert got[0].match_basis == "cpe_range" and got[0].confidence < 0.5


def test_no_version_no_candidates_and_no_query():
    index = FakeIndex([item("CVE-2021-41773")])
    assert CandidateMatcher(FakeIntel(), index).match(svc(cpe=("cpe:/a:apache:http_server",))) == []
    assert index.queries == []


def test_kev_and_epss_enriched_and_ordered_first():
    items = [item("CVE-2021-1111"), item("CVE-2021-22222")]
    intel = FakeIntel(kev={"CVE-2021-22222"}, epss={"CVE-2021-1111": 0.9, "CVE-2021-22222": 0.1})
    got = CandidateMatcher(intel, FakeIndex(items)).match(svc())
    assert [c.cve_id for c in got] == ["CVE-2021-22222", "CVE-2021-1111"] and got[0].kev is True and got[1].epss == 0.9


def test_capped_at_25():
    items = [item(f"CVE-2020-{1000 + n}") for n in range(60)]
    assert len(CandidateMatcher(FakeIntel(), FakeIndex(items)).match(svc())) == MAX_CANDIDATES


def test_distro_banner_high_backport_risk():
    got = CandidateMatcher(FakeIntel(), FakeIndex([item("CVE-2021-41773")])).match(svc(extrainfo="(Ubuntu)"))
    assert got[0].backport_risk == "high"
    assert CandidateMatcher.backport_risk(svc(product="Acme thing", version="1.0", extrainfo="")) == "low"


def test_unknown_or_malformed_cve_ids_dropped():
    items = [item("CVE-2021-41773"), item("CVE-1-2"), item("not-a-cve"), item("")]
    got = CandidateMatcher(FakeIntel(known={"CVE-2021-41773"}), FakeIndex(items)).match(svc())
    assert [c.cve_id for c in got] == ["CVE-2021-41773"]
    assert CandidateMatcher(FakeIntel(known=set()), FakeIndex([item("CVE-2021-41773")])).match(svc()) == []


def test_no_index_returns_empty_and_reports_unavailable():
    matcher = CandidateMatcher(None, None)
    assert matcher.match(svc()) == [] and not matcher.available


@pytest.mark.parametrize(
    "bad", ["cpe:/a:", "", "cpe:2.3:a:::", "cpe:2.3:a:x:y", "nonsense", "cpe:/a:x:y:-", "cpe:/a:x:y:*"]
)
def test_malformed_cpe_ignored(bad):
    assert CandidateMatcher.to_cpe23(bad) is None


def test_cpe22_and_cpe23_forms():
    assert CandidateMatcher.to_cpe23("cpe:/a:openbsd:openssh:7.2p2") == "cpe:2.3:a:openbsd:openssh:7.2p2:*:*:*:*:*:*:*"
    cpe = "cpe:2.3:a:openbsd:openssh:7.2p2:*:*:*:*:*:*:*"
    assert CandidateMatcher.to_cpe23(cpe) == cpe


def test_duplicate_cves_across_cpes_collapsed():
    service = svc(cpe=("cpe:/a:apache:http_server:2.4.18", "cpe:/a:apache:http_server:2.4.18"))
    assert len(CandidateMatcher(FakeIntel(), FakeIndex([item("CVE-2021-41773")])).match(service)) == 1
