"""CpeMatcher: candidates with confidence, never certainty."""

from pathlib import Path

import pytest

from gva.intel.enrichment import CpeMatcher
from gva.intel.store import IntelStore


def cpe(version: str, vendor: str = "apache", product: str = "log4j") -> str:
    return f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"


def ids(found) -> list[str]:  # type: ignore[no-untyped-def]
    return [c.cve_id for c in found]


def test_version_in_range_high_confidence(loaded_store: IntelStore) -> None:
    found = CpeMatcher(loaded_store).match(cpe("2.14.1"))
    assert ids(found) == ["CVE-2021-44228"] and found[0].confidence == 0.9


def test_version_outside_range_excluded(loaded_store: IntelStore) -> None:
    matcher = CpeMatcher(loaded_store)
    assert matcher.match(cpe("2.15.0")) == []
    assert matcher.match(cpe("1.2.17")) == []


def test_exact_listed_version(loaded_store: IntelStore) -> None:
    found = CpeMatcher(loaded_store).match(cpe("1.2.3", "example", "widget"))
    assert ids(found) == ["CVE-2022-0001"] and found[0].reasons == ["exact version listed"]
    assert CpeMatcher(loaded_store).match(cpe("1.2.4", "example", "widget")) == []


def test_wildcard_entry_without_bounds_is_low_confidence(loaded_store: IntelStore) -> None:
    loaded_store.conn.execute(
        "INSERT INTO cve_cpe VALUES('CVE-2020-0002','cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*',1,NULL,NULL,NULL,NULL)"
    )
    found = {c.cve_id: c for c in CpeMatcher(loaded_store).match(cpe("9.9.9"))}
    assert found["CVE-2020-0002"].confidence == 0.4


def test_vendor_product_mismatch_excluded(loaded_store: IntelStore) -> None:
    matcher = CpeMatcher(loaded_store)
    assert matcher.match(cpe("2.14.1", "apache", "log4j2")) == []
    assert matcher.match(cpe("2.14.1", "other", "log4j")) == []
    assert matcher.match(cpe("2.14.1", "apache", "%")) == []
    assert matcher.match(cpe("2.14.1", "apache", "log_j")) == []


def test_version_unknown_gives_low_confidence_candidates(loaded_store: IntelStore) -> None:
    for unknown in ("*", "-", ""):
        found = CpeMatcher(loaded_store).match(cpe(unknown))
        assert found and all(c.confidence <= 0.2 for c in found)


JUNK = ["1.0-rc1~deb9u2", "2\\:1.2.3-4", "9" * 300, "١٢٣", "abc", "2.14.1; DROP TABLE cve", "..."]


@pytest.mark.parametrize("junk", JUNK)
def test_junk_versions(loaded_store: IntelStore, junk: str) -> None:
    found = CpeMatcher(loaded_store).match(cpe(junk))
    assert all(c.confidence <= 0.5 or c.confidence == 0.9 for c in found)


def test_backport_suffix_lowers_confidence(loaded_store: IntelStore) -> None:
    plain = CpeMatcher(loaded_store).match(cpe("2.14.1"))[0]
    debian = CpeMatcher(loaded_store).match(cpe("2.14.1-1~deb11u1"))[0]
    assert debian.confidence == pytest.approx(plain.confidence - 0.2)
    assert any("backport" in r for r in debian.reasons)


def test_epoch_prefix_handled(loaded_store: IntelStore) -> None:
    found = CpeMatcher(loaded_store).match(cpe("1\\:2.14.1"))
    assert ids(found) == ["CVE-2021-44228"]


@pytest.mark.parametrize(
    "bad",
    ["", "cpe:2.3:a", "not a cpe", "cpe:2.2:a:apache:log4j:2.14.1", "cpe:2.3:a::log4j:1:*:*:*:*:*:*:*", "a:" * 400],
)
def test_malformed_cpe_returns_empty(loaded_store: IntelStore, bad: str) -> None:
    assert CpeMatcher(loaded_store).match(bad) == []


def test_non_string_cpe_returns_empty(loaded_store: IntelStore) -> None:
    assert CpeMatcher(loaded_store).match(None) == []  # type: ignore[arg-type]


def test_results_sorted_and_capped_at_200(loaded_store: IntelStore) -> None:
    criteria = "cpe:2.3:a:big:thing:*:*:*:*:*:*:*:*"
    rows = [(f"CVE-2000-{n:04d}", criteria, 1, None, None, None, None) for n in range(300)]
    loaded_store.conn.executemany("INSERT INTO cve_cpe VALUES(?,?,?,?,?,?,?)", rows)
    found = CpeMatcher(loaded_store).match(cpe("1.0", "big", "thing"))
    assert len(found) == 200 and ids(found) == sorted(ids(found))


def test_unparsed_bound_gives_low_confidence(loaded_store: IntelStore) -> None:
    loaded_store.conn.execute(
        "INSERT INTO cve_cpe VALUES('CVE-2020-0003','cpe:2.3:a:odd:thing:*:*:*:*:*:*:*:*',1,'abc',NULL,NULL,NULL)"
    )
    found = CpeMatcher(loaded_store).match(cpe("1.0", "odd", "thing"))
    assert [c.confidence for c in found] == [0.3]


def test_from_path_opens_read_only_or_gives_none(loaded_store: IntelStore, tmp_path: Path) -> None:
    loaded_store.close()
    matcher = CpeMatcher.from_path(loaded_store.path)
    assert matcher is not None and matcher.store.readonly
    assert ids(matcher.match(cpe("2.14.1"))) == ["CVE-2021-44228"]
    assert CpeMatcher.from_path(tmp_path / "nothing-here.db") is None
    assert not (tmp_path / "nothing-here.db").exists()


def test_match_on_a_broken_connection_returns_empty(loaded_store: IntelStore) -> None:
    matcher = CpeMatcher(loaded_store)
    loaded_store.close()
    assert matcher.match(cpe("2.14.1")) == []
