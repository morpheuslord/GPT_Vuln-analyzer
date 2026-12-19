"""Correlation SQL on a small in-memory store: sliding windows, bands, distinct counts, sums and sequences."""

from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from gva.ingest.store import StoredRecord
from gva.rules.model import Correlation, CorrelationType, Escalation, LogSource, RuleSkipped
from tests.rules.compiler_fakes import Rig, at, cloud, dns, flow, login, spec, web

NETWORK = LogSource(product="gva", category="network")
AUTH = LogSource(product="gva", category="auth")
ANY_404 = {"s": {"code": 404}, "condition": "s"}


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Any]:
    made: list[Rig] = []

    def build(records: list[StoredRecord]) -> Rig:
        made.append(Rig(tmp_path, records))
        return made[-1]

    yield build
    for item in made:
        item.close()


def count(bands: dict[str, int], timespan_s: int = 300, group_by: list[str] | None = None, **extra: Any) -> Correlation:
    return Correlation(type=CorrelationType.EVENT_COUNT, group_by=group_by or ["src"], timespan_s=timespan_s,
                       bands=bands, **extra)  # fmt: skip


def requests(times: list[float], src: str = "203.0.113.5", start: int = 0) -> list[StoredRecord]:
    return [web(start + i, t, src=src) for i, t in enumerate(times)]


# --- event_count ---------------------------------------------------------------------------


def test_event_count_finds_the_busiest_window(rig) -> None:  # type: ignore[no-untyped-def]
    # Five requests spread over 400 seconds: the best 300 second window holds four of them.
    r = rig(requests([0, 100, 200, 300, 400]))
    rows = r.run(spec(ANY_404, correlation=count({"medium": 3, "high": 5})))
    assert len(rows) == 1
    row = rows[0]
    assert (row["subject"], row["peak"], row["severity"], row["total"]) == ("203.0.113.5", 4, "medium", 4)
    assert row["first_time"] == at(0).replace(tzinfo=None) and row["last_time"] == at(300).replace(tzinfo=None)
    assert row["record_ids"] == ["W00000", "W00001", "W00002", "W00003"]


def test_boundary_records_exactly_the_timespan_apart_share_a_window(rig) -> None:  # type: ignore[no-untyped-def]
    together = rig(requests([0, 300])).run(spec(ANY_404, correlation=count({"low": 2})))
    apart = rig(requests([0, 301])).run(spec(ANY_404, correlation=count({"low": 2})))
    assert [(row["peak"], row["total"]) for row in together] == [(2, 2)]
    assert apart == []


def test_below_the_lowest_band_gives_no_row_and_bands_pick_the_severity(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig(requests([0, 1, 2, 3, 4]))
    assert r.run(spec(ANY_404, correlation=count({"medium": 6}))) == []
    bands = {"low": 2, "medium": 4, "high": 6}
    assert r.run(spec(ANY_404, correlation=count(bands)))[0]["severity"] == "medium"
    assert r.run(spec(ANY_404, correlation=count({"low": 5, "critical": 5})))[0]["severity"] == "critical"
    assert r.run(spec(ANY_404, correlation=count({"low": 1})))[0]["severity"] == "low"


def test_groups_are_counted_separately(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig(
        requests([0, 1, 2], src="203.0.113.5")
        + requests([0, 1], src="203.0.113.6", start=10)
        + [web(20, 5, src="203.0.113.7")]
    )
    rows = r.run(spec(ANY_404, correlation=count({"low": 2})))
    assert {(row["subject"], row["peak"]) for row in rows} == {("203.0.113.5", 3), ("203.0.113.6", 2)}


def test_records_are_capped_at_twenty_but_the_total_is_exact(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig(requests([float(i) for i in range(35)]))
    row = r.run(spec(ANY_404, correlation=count({"low": 1})))[0]
    assert len(row["record_ids"]) == 20 and row["total"] == 35 and row["peak"] == 35


def test_records_without_a_time_never_count(rig) -> None:  # type: ignore[no-untyped-def]
    untimed = cloud(0, 0, "DeleteTrail").model_copy(update={"time": None})
    r = rig([untimed, cloud(1, 1, "DeleteTrail"), cloud(2, 2, "DeleteTrail")])
    rule = spec({"s": {"eventName": "DeleteTrail"}, "condition": "s"}, LogSource(product="aws", service="cloudtrail"),
                correlation=count({"low": 1}, group_by=["userIdentity.userName"]))  # fmt: skip
    row = r.run(rule)[0]
    assert (row["subject"], row["peak"]) == ("alice", 2)


def test_group_by_a_virtual_field(rig) -> None:  # type: ignore[no-untyped-def]
    names = ["a.example.com", "b.example.com", "c.example.com", "x.other.org"]
    r = rig([dns(i, i, name) for i, name in enumerate(names)])
    rule = spec({"s": {"label_count|gte": 3}, "condition": "s"}, LogSource(product="gva", category="dns"),
                correlation=count({"low": 2}, group_by=["base_domain"]))  # fmt: skip
    assert [(row["subject"], row["peak"]) for row in r.run(rule)] == [("example.com", 3)]


def test_the_default_subject_is_used_when_no_group_by(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig(requests([0, 1]))
    rule = spec(ANY_404, correlation=Correlation(type=CorrelationType.EVENT_COUNT, timespan_s=60, bands={"low": 1}))
    assert r.run(rule)[0]["subject"] == "203.0.113.5"


def test_the_condition_may_be_a_list_of_alternatives(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig([web(0, 0, code=404), web(1, 1, code=500), web(2, 2, code=200)])
    rule = spec({"a": {"code": 404}, "b": {"code": 500}, "condition": ["a", "b"]}, correlation=count({"low": 1}))
    assert r.run(rule)[0]["peak"] == 2


# --- value_count and value_sum ---------------------------------------------------------------


def scan(ports: list[int], start: int = 0, base: float = 0, step: float = 1) -> list[StoredRecord]:
    return [flow(start + i, base + i * step, "10.0.0.1", "10.0.0.2", port) for i, port in enumerate(ports)]


def test_value_count_counts_distinct_values_in_a_window(rig) -> None:  # type: ignore[no-untyped-def]
    # Ports 1-3 early, 4-5 an hour later: five in total, never more than three in one window.
    # ``total`` is the records in the peak window, which ends at the first record that reaches the peak.
    r = rig(scan([1, 2, 3, 3, 3]) + scan([4, 5], start=10, base=3600))
    rule = spec({"s": {"dport|gte": 0}, "condition": "s"}, NETWORK,
                correlation=Correlation(type=CorrelationType.VALUE_COUNT, group_by=["src", "dst"], field="dport",
                                        timespan_s=300, bands={"low": 3}))  # fmt: skip
    row = r.run(rule)[0]
    assert (row["subject"], row["peak"], row["total"]) == ("10.0.0.1 / 10.0.0.2", 3, 3)
    wide = rule.model_copy(update={"correlation": rule.correlation.model_copy(update={"timespan_s": 7200})})  # type: ignore[union-attr]
    assert r.run(wide)[0]["peak"] == 5


def test_value_count_ignores_records_without_the_field(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig([web(0, 0), web(1, 1)])
    rule = spec(ANY_404, correlation=Correlation(type=CorrelationType.VALUE_COUNT, group_by=["src"], field="host",
                                                 timespan_s=60, bands={"low": 1}))  # fmt: skip
    assert r.run(rule) == []


def test_value_count_stays_fast_on_a_big_scan(rig) -> None:  # type: ignore[no-untyped-def]
    # One host sweeping 3 000 flows over 1 000 distinct ports: the old list-per-row window took many seconds.
    r = rig(scan([1 + i % 1000 for i in range(3_000)]))
    rule = spec({"s": {"dport|gte": 0}, "condition": "s"}, NETWORK,
                correlation=Correlation(type=CorrelationType.VALUE_COUNT, group_by=["src", "dst"], field="dport",
                                        timespan_s=7200, bands={"low": 3}))  # fmt: skip
    began = time.monotonic()
    rows = r.run(rule)
    assert time.monotonic() - began < 10
    assert [(row["peak"], row["severity"]) for row in rows] == [(1000, "low")]


def test_value_sum_adds_values_inside_the_window_only(rig) -> None:  # type: ignore[no-untyped-def]
    records = [
        flow(0, 0, "10.0.0.1", "8.8.8.8", 443, "ACCEPT", 600),
        flow(1, 10, "10.0.0.1", "8.8.8.8", 443, "ACCEPT", 600),
        flow(2, 5000, "10.0.0.1", "8.8.8.8", 443, "ACCEPT", 900),
    ]  # fmt: skip
    r = rig(records)
    rule = spec({"s": {"src_is_private": True, "dst_is_public": True, "bytes|gte": 1}, "condition": "s"}, NETWORK,
                correlation=Correlation(type=CorrelationType.VALUE_SUM, group_by=["src", "dst"], field="bytes",
                                        timespan_s=300, bands={"medium": 1000, "high": 5000}))  # fmt: skip
    row = r.run(rule)[0]
    assert (row["peak"], row["severity"], row["total"]) == (1200, "medium", 2)


# --- temporal ----------------------------------------------------------------------------------


def sequence_rule(steps: list[str], timespan_s: int = 3600, **changes: Any) -> Any:
    detection = {
        "failed": {"outcome": "failure"},
        "signed_in": {"outcome": "success"},
        "condition": "failed or signed_in",
    }
    correlation = Correlation(
        type=CorrelationType.TEMPORAL, group_by=["ip"], timespan_s=timespan_s, sequence=steps, bands={"high": 1}
    )
    return spec(detection, AUTH, correlation=correlation, **changes)


FAIL_FAIL_FAIL_OK = ["failed", "failed", "failed", "signed_in"]


def test_temporal_needs_each_step_in_order_with_repeats_as_separate_events(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig([login(0, 0, False), login(1, 10, False), login(2, 20, False), login(3, 30, True)])
    row = r.run(sequence_rule(FAIL_FAIL_FAIL_OK))[0]
    assert (row["subject"], row["peak"], row["severity"], row["total"]) == ("198.51.100.7", 1, "high", 4)
    assert row["record_ids"] == ["L00000", "L00001", "L00002", "L00003"]
    # Only two failures before the sign-in is not three.
    assert (
        rig([login(0, 0, False), login(1, 10, False), login(2, 30, True)]).run(sequence_rule(FAIL_FAIL_FAIL_OK)) == []
    )


def test_temporal_order_window_and_group_matter(rig) -> None:  # type: ignore[no-untyped-def]
    wrong_order = rig([login(0, 0, True), login(1, 10, False), login(2, 20, False), login(3, 30, False)])
    assert wrong_order.run(sequence_rule(FAIL_FAIL_FAIL_OK)) == []
    spread = rig([login(0, 0, False), login(1, 10, False), login(2, 20, False), login(3, 30, True)])
    assert spread.run(sequence_rule(FAIL_FAIL_FAIL_OK, timespan_s=29)) == []
    assert len(spread.run(sequence_rule(FAIL_FAIL_FAIL_OK, timespan_s=30))) == 1  # exactly the timespan still fits
    mixed = rig([login(0, 0, False, ip="198.51.100.1"), login(1, 10, False, ip="198.51.100.2"),
                 login(2, 20, False, ip="198.51.100.1"), login(3, 30, True, ip="198.51.100.2")])  # fmt: skip
    assert mixed.run(sequence_rule(FAIL_FAIL_FAIL_OK)) == []


def test_temporal_stays_fast_on_a_big_brute_force(rig) -> None:  # type: ignore[no-untyped-def]
    # 3 000 failures in an hour, then a sign-in: every failure with four later ones starts a complete chain.
    r = rig([login(i, i * 1.0, False) for i in range(3_000)] + [login(3_000, 3600, True)])
    began = time.monotonic()
    rows = r.run(sequence_rule(["failed"] * 5 + ["signed_in"]))
    assert time.monotonic() - began < 10
    assert (rows[0]["subject"], rows[0]["peak"], rows[0]["severity"]) == ("198.51.100.7", 2_996, "high")
    assert len(rows[0]["record_ids"]) == 20


def test_temporal_counts_every_start_that_completes(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig([login(i, i, False) for i in range(4)] + [login(9, 9, True)])
    assert r.run(sequence_rule(FAIL_FAIL_FAIL_OK))[0]["peak"] == 2


def test_temporal_with_unknown_step_is_a_skip(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig([login(0, 0, False)])
    with pytest.raises(RuleSkipped, match="no selection named"):
        r.compiler.compile(sequence_rule(["failed", "ghost"]))


# --- escalations and bad input -------------------------------------------------------------------


def test_escalation_applies_when_any_record_in_the_peak_window_matches(rig) -> None:  # type: ignore[no-untyped-def]
    records = [*requests([0, 1, 2]), web(9, 3, code=200)]
    r = rig(records)
    rule = spec({"s": {"code": 404}, "served": {"code": 200}, "condition": "s"}, correlation=count({"low": 1}),
                escalations=[Escalation(selection="served", level="high")])  # fmt: skip
    # The 200 answer is not in the base condition, so it is not in the peak window: no escalation.
    assert r.run(rule)[0]["escalated_level"] is None
    both = spec({"s": {"code": [404, 200]}, "served": {"code": 200}, "condition": "s"}, correlation=count({"low": 1}),
                escalations=[Escalation(selection="served", level="high")])  # fmt: skip
    assert r.run(both)[0]["escalated_level"] == "high"


def test_temporal_escalation(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig([login(0, 0, False, user="root"), login(1, 10, True, user="root")])
    detection = {
        "failed": {"outcome": "failure"},
        "ok": {"outcome": "success"},
        "root": {"outcome": "success", "user": "root"},
        "condition": "failed or ok",
    }
    correlation = Correlation(
        type=CorrelationType.TEMPORAL, group_by=["ip"], timespan_s=60, sequence=["failed", "ok"], bands={"medium": 1}
    )
    rule = spec(detection, AUTH, correlation=correlation, escalations=[Escalation(selection="root", level="critical")])
    row = r.run(rule)[0]
    assert (row["severity"], row["escalated_level"]) == ("medium", "critical")


def test_hostile_group_by_and_field_are_skips_not_sql(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig(requests([0]))
    for corr in (
        count({"low": 1}, group_by=["src'; DROP TABLE events; --"]),
        Correlation(type=CorrelationType.VALUE_SUM, group_by=["src"], field="nope", timespan_s=60, bands={"low": 1}),
        count({"low": 1}, group_by=["x" * 300]),
    ):
        with pytest.raises(RuleSkipped):
            r.compiler.compile(spec(ANY_404, correlation=corr))
    assert r.store.count() == 1


def test_no_matching_records_give_no_rows(rig) -> None:  # type: ignore[no-untyped-def]
    r = rig(requests([0, 1]))
    assert r.run(spec({"s": {"code": 999}, "condition": "s"}, correlation=count({"low": 1}))) == []
    empty = rig([])
    assert empty.run(spec(ANY_404, correlation=count({"low": 1}))) == []


def test_bands_and_window_overrides_flow_through_the_spec(rig) -> None:  # type: ignore[no-untyped-def]
    from gva.rules.model import RuleOverride

    r = rig(requests([0, 100, 400]))
    rule = spec(ANY_404, correlation=count({"low": 3}))
    assert r.run(rule) == []
    wider = rule.with_override(RuleOverride(timespan_s=600))
    assert r.run(wider)[0]["peak"] == 3
