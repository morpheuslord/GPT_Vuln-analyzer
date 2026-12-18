"""Findings paging, filters and diff."""

from __future__ import annotations

from gva.core.evidence import Severity
from gva.core.findings import ReconciliationState
from tests.interfaces.api.conftest import Rig, make_finding


def finished(rig: Rig, **body: object) -> str:
    rid = rig.scan(**body).json()["run_id"]
    rig.finish(rid)
    return rid


def test_first_page_and_next_offset(rig: Rig) -> None:
    rig.runner.findings = [make_finding(f"f{i:02}") for i in range(5)]
    rid = finished(rig)
    page = rig.client.get(f"/runs/{rid}/findings?limit=2").json()
    assert page["total"] == 5 and len(page["items"]) == 2 and page["next_offset"] == 2
    last = rig.client.get(f"/runs/{rid}/findings?limit=2&offset=4").json()
    assert len(last["items"]) == 1 and last["next_offset"] is None


def test_paging_walks_everything_without_duplicates(rig: Rig) -> None:
    rig.runner.findings = [make_finding(f"f{i:02}") for i in range(7)]
    rid = finished(rig)
    seen, offset = [], 0
    while offset is not None:
        page = rig.client.get(f"/runs/{rid}/findings?limit=3&offset={offset}").json()
        seen += [f["fingerprint"] for f in page["items"]]
        offset = page["next_offset"]
    assert sorted(seen) == sorted(set(seen)) and len(seen) == 7


def test_bad_paging_values_422(rig: Rig) -> None:
    rid = finished(rig)
    for q in (
        "limit=0",
        "limit=-1",
        "limit=501",
        "limit=abc",
        "offset=-1",
        "min_severity=loud",
        "state=NOPE",
        "diff=sideways",
    ):
        assert rig.client.get(f"/runs/{rid}/findings?{q}").status_code == 422, q


def test_offset_past_the_end_is_empty(rig: Rig) -> None:
    rid = finished(rig)
    page = rig.client.get(f"/runs/{rid}/findings?offset=9999").json()
    assert page["items"] == [] and page["next_offset"] is None


def test_state_and_severity_filters_and_order(rig: Rig) -> None:
    rig.runner.findings = [
        make_finding("a", Severity.LOW),
        make_finding("b", Severity.CRITICAL, ReconciliationState.AGREE),
        make_finding("c", Severity.MEDIUM),
    ]
    rid = finished(rig)
    order = [f["fingerprint"] for f in rig.client.get(f"/runs/{rid}/findings").json()["items"]]
    assert order == ["b", "c", "a"]
    assert len(rig.client.get(f"/runs/{rid}/findings?min_severity=medium").json()["items"]) == 2
    assert [f["fingerprint"] for f in rig.client.get(f"/runs/{rid}/findings?state=AGREE").json()["items"]] == ["b"]


def test_hypotheses_only_when_asked(rig: Rig) -> None:
    rid = finished(rig)
    assert rig.client.get(f"/runs/{rid}/findings").json()["hypotheses"] == []
    assert len(rig.client.get(f"/runs/{rid}/findings?include_hypotheses=true").json()["hypotheses"]) == 1


def test_running_run_gives_409(rig: Rig) -> None:
    import asyncio

    rig.runner.gate = asyncio.Event()
    rid = rig.scan().json()["run_id"]
    res = rig.client.get(f"/runs/{rid}/findings")
    assert res.status_code == 409 and res.json()["code"] == "run_not_finished"
    rig.client.portal.call(rig.runner.gate.set)  # type: ignore[union-attr]


def test_unknown_and_hostile_run_ids_404(rig: Rig) -> None:
    # ".." is sent percent-encoded: the HTTP client folds a bare "/runs/../findings" into
    # "/findings" before it leaves, so the hostile id would never reach the run route.
    for rid in ("r-none", "%2E%2E", "x" * 100):
        assert rig.client.get(f"/runs/{rid}/findings").status_code == 404


def test_diff_new_unchanged_resolved(rig: Rig) -> None:
    rig.runner.findings = [make_finding("a"), make_finding("b")]
    finished(rig)
    rig.runner.findings = [make_finding("b"), make_finding("c")]
    second = finished(rig)
    fp = lambda kind: [f["fingerprint"] for f in rig.client.get(f"/runs/{second}/findings?diff={kind}").json()["items"]]  # noqa: E731
    assert fp("new") == ["c"] and fp("unchanged") == ["b"] and fp("resolved") == ["a"]


def test_diff_first_run_everything_new(rig: Rig) -> None:
    rid = finished(rig)
    page = rig.client.get(f"/runs/{rid}/findings?diff=new").json()
    assert page["total"] == 2 and page["diff"] == "new"
    assert rig.client.get(f"/runs/{rid}/findings?diff=resolved").json()["total"] == 0


def test_findings_by_name_uses_latest_run(rig: Rig) -> None:
    finished(rig)
    rig.runner.findings = [make_finding("z")]
    finished(rig)
    page = rig.client.get("/findings?name=echo").json()
    assert [f["fingerprint"] for f in page["items"]] == ["z"]


def test_findings_by_run_id_and_errors(rig: Rig) -> None:
    rid = finished(rig)
    assert rig.client.get(f"/findings?run_id={rid}").json()["total"] == 2
    assert rig.client.get("/findings").status_code == 400
    assert rig.client.get("/findings?name=unknown").status_code == 404
    assert rig.client.get("/findings?run_id=nope").status_code == 404


def test_stored_run_not_in_memory_is_served_from_db(rig: Rig) -> None:
    rig.db.runs["old-run"] = ("echo", [make_finding("old")])
    rig.db.order.append("old-run")
    assert rig.client.get("/runs/old-run/findings").json()["total"] == 1


def test_hypotheses_never_in_findings(rig: Rig) -> None:
    rid = finished(rig)
    page = rig.client.get(f"/runs/{rid}/findings?include_hypotheses=true").json()
    assert "h" not in [f["fingerprint"] for f in page["items"]]
    assert [h["fingerprint"] for h in page["hypotheses"]] == ["h"]


def test_diff_of_unknown_run_404(rig: Rig) -> None:
    assert rig.client.get("/findings?run_id=r-nope&diff=new").status_code == 404
    assert rig.client.get("/runs/r-nope/findings?diff=resolved").status_code == 404


def test_stored_run_with_no_findings_is_empty_not_missing(rig: Rig) -> None:
    rig.db.runs["quiet-run"] = ("echo", [])
    rig.db.order.append("quiet-run")
    page = rig.client.get("/runs/quiet-run/findings").json()
    assert page["total"] == 0 and page["items"] == []


def test_diff_works_for_runs_only_in_the_database(rig: Rig) -> None:
    rig.db.runs["old-1"] = ("echo", [make_finding("a"), make_finding("b")])
    rig.db.runs["old-2"] = ("echo", [make_finding("b"), make_finding("c")])
    rig.db.order += ["old-1", "old-2"]
    fp = lambda kind: [f["fingerprint"] for f in rig.client.get(f"/runs/old-2/findings?diff={kind}").json()["items"]]  # noqa: E731
    assert fp("new") == ["c"] and fp("unchanged") == ["b"] and fp("resolved") == ["a"]


def test_hostile_name_query_is_bounded(rig: Rig) -> None:
    assert rig.client.get("/findings?name=" + "x" * 5000).status_code == 422
    assert rig.client.get("/findings?name=%27%3B%20DROP%20TABLE%20runs%3B--").status_code == 404
