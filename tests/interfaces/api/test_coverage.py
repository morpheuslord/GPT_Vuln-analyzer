"""``GET /runs/{id}`` says what each tool analysed, cleaned and with secrets masked."""

from __future__ import annotations

from gva.core.evidence import Coverage, CoverageItem, DeterministicReport, Fact
from gva.interfaces.web.contract import ContractExporter
from tests.interfaces.api.conftest import Rig

ESC = "\x1b"


def report(coverage: Coverage | None = None, facts: int = 0) -> DeterministicReport:
    return DeterministicReport(
        tool="echo",
        subject="example.com",
        facts=[Fact(fact_id=f"f{i}", kind="port", subject="h", value=i, source="s") for i in range(facts)],
        findings=[],
        coverage=coverage or Coverage(),
    )


def test_run_status_carries_coverage(rig: Rig) -> None:
    rig.runner.reports = [
        report(
            Coverage(
                summary=f"Read 2 files {ESC}[31m(1 kB)",
                items=[CoverageItem(label="files read", value="2 of 2")],
                sample=["a", "password=hunter2", "c", "d"],
                stored=False,
            )
        ),
        report(facts=2),
    ]
    rid = rig.scan(mfa_token="mfa-123456").json()["run_id"]
    done = rig.finish(rid)
    first, second = done["coverage"]
    assert first["tool"] == "echo" and first["subject"] == "example.com" and first["fallback"] is False
    data = first["coverage"]
    assert data["summary"] == "Read 2 files (1 kB)" and ESC not in str(done)
    assert data["items"] == [{"label": "files read", "value": "2 of 2"}]
    assert data["sample"] == ["a", "password=REDACTED", "c"]  # three lines by default
    assert data["stored"] is False
    assert second["fallback"] is True and second["coverage"]["summary"].startswith("2 facts about example.com")
    assert rig.client.get("/runs").json()[0]["coverage"] == done["coverage"]


def test_queued_run_has_no_coverage_yet(rig: Rig) -> None:
    import asyncio

    rig.runner.gate = asyncio.Event()
    rid = rig.scan().json()["run_id"]
    assert rig.client.get(f"/runs/{rid}").json()["coverage"] == []
    rig.client.portal.call(rig.runner.gate.set)  # type: ignore[union-attr]
    assert rig.finish(rid)["coverage"] == []


def test_contract_names_the_coverage_models() -> None:
    defs = ContractExporter().schema()["$defs"]
    assert {"Coverage", "CoverageItem", "ReportCoverage"} <= set(defs)
    assert defs["RunStatus"]["properties"]["coverage"]["items"]["$ref"] == "#/$defs/ReportCoverage"
