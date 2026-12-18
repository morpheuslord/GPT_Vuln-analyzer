import json

from gva.tools.api.graph import DependencyGraph
from gva.tools.api.models import ReplayRecord, ReplayRequest
from gva.tools.api.oracles import DataExposureOracle, LeakageOracle, MassAssignmentOracle, OracleContext
from gva.tools.api.planner import ProbePlanner
from tests.tools.api.conftest import FakeGuard, load_spec, make_inputs, probe


def record(body, status=200, headers=None, op="getOrder", text=None):
    req = ReplayRequest(
        op_id=op, method="GET", path="/v2/orders/1", identity="alice", oracle="bola", object_ref="1", purpose="owner"
    )
    raw = text if text is not None else json.dumps(body)
    return ReplayRecord(
        request=req, status=status, headers=headers or {}, body_json=body, body_text=raw, body_sha256="x"
    )


def ctx():
    return OracleContext(load_spec(), make_inputs())


async def test_excess_fields_reported_by_path_without_values():
    records, _, spec, inputs, _ = await probe({"excess_fields"})
    found = DataExposureOracle().evaluate(records, OracleContext(spec, inputs))
    assert found
    detail = found[0].detail
    assert {"password_hash", "internal_notes"} <= set(detail["undeclared"])
    # The hit names fields only; the raw bodies ride along in its records, which go to quarantined spans.
    summary = found[0].model_dump_json(exclude={"records"})
    assert "pbkdf2" not in summary and "vip customer" not in summary


def test_declared_sensitive_field_reported():
    rec = record({"id": 1, "item": "x", "owner_id": 1, "note": "n"}, op="getOrder")
    spec = load_spec()
    spec.operation("getOrder").response_schemas["200"]["properties"]["note"] = {"type": "string"}
    found = DataExposureOracle().evaluate([record({"id": 1, "api_key": "k"})], OracleContext(spec, make_inputs()))
    assert found and "api_key" in found[0].detail["sensitive"]
    assert DataExposureOracle().evaluate([rec], OracleContext(spec, make_inputs())) == []


async def test_clean_response_no_hit():
    records, _, spec, inputs, _ = await probe()
    assert DataExposureOracle().evaluate(records, OracleContext(spec, inputs)) == []


def test_stack_trace_detected_and_text_not_in_hit():
    rec = record(None, 500, text='Traceback (most recent call last):\n  File "/usr/lib/python3/x.py"')
    found = LeakageOracle().evaluate([rec], ctx())
    assert found and {"python-traceback", "server-path"} <= set(found[0].detail["signatures"])
    assert "/usr/lib" not in found[0].model_dump_json(exclude={"records"})


def test_version_banner_detected():
    found = LeakageOracle().evaluate([record({"a": 1}, headers={"x-powered-by": "Flask/2.0.1"})], ctx())
    assert found and found[0].severity == 1


def test_no_banner_without_version_digits():
    assert LeakageOracle().evaluate([record({"a": 1}, headers={"server": "nginx"})], ctx()) == []


async def test_stack_trace_from_vulnerable_app():
    from vuln_app import VulnApp

    from tests.tools.api.conftest import make_executor

    ex = make_executor(VulnApp({"stack_trace"}))
    rec = await ex.execute(
        ReplayRequest(op_id="getOrder", method="GET", path="/v2/orders/abc", identity="alice", oracle="x")
    )
    assert LeakageOracle().evaluate([rec], ctx())


def mass_inputs(**kw):
    return make_inputs(owned=True, allow_state_changing=True, **kw)


async def run_mass(flaws):
    return await probe(
        flaws,
        inputs=mass_inputs(),
        planner_method="plan_mass_assignment",
        guard=FakeGuard(intrusive=True, state_changing=True),
    )


async def test_mass_assignment_detected_on_flawed_app():
    records, _, spec, inputs, _ = await run_mass({"mass_assign"})
    found = MassAssignmentOracle().evaluate(records, OracleContext(spec, inputs))
    assert [h.detail["field"] for h in found] == ["owner_id"]
    assert len(found[0].records) == 3


async def test_marker_ignored_by_fixed_app_no_hit():
    records, _, spec, inputs, _ = await run_mass(set())
    assert records and MassAssignmentOracle().evaluate(records, OracleContext(spec, inputs)) == []


def test_mass_assignment_not_planned_without_state_changing_gate():
    spec = load_spec()
    reqs, skips = ProbePlanner(spec, DependencyGraph(spec), make_inputs(owned=True)).plan_mass_assignment()
    assert reqs == [] and "state_changing_disabled" in skips[0]


def test_mass_assignment_needs_owned_identity():
    spec = load_spec()
    reqs, skips = ProbePlanner(
        spec, DependencyGraph(spec), make_inputs(owned=False, allow_state_changing=True)
    ).plan_mass_assignment()
    assert reqs == [] and "operator-owned" in skips[0]


async def test_mass_assignment_refused_by_executor_when_scope_closed():
    records, *_ = await probe(
        {"mass_assign"},
        inputs=mass_inputs(),
        planner_method="plan_mass_assignment",
        guard=FakeGuard(intrusive=True, state_changing=False),
    )
    assert not any(r.request.method == "PATCH" for r in records)


def test_non_json_and_huge_bodies_ignored_safely():
    big = record(None, text="x" * 10_000_000)
    assert DataExposureOracle().evaluate([big, record(None, text="<html>")], ctx()) == []
    assert LeakageOracle().evaluate([big], ctx()) == []


def test_mass_oracle_ignores_records_from_other_probes():
    from gva.tools.api.oracles import Role

    def rec(role, body, oracle):
        req = ReplayRequest(
            op_id="patchOrder",
            method="PATCH" if role is Role.MARKER else "GET",
            path="/v2/orders/9",
            identity="alice",
            oracle=oracle,
            object_ref="9",
            purpose=role.value,
            json_body={"owner_id": 0} if role is Role.MARKER else None,
        )
        return ReplayRecord(request=req, status=200, body_json=body, body_text="x")

    # Lifecycle and traffic records reuse the baseline and reread roles; they must not pass as a mass probe.
    records = [
        rec(Role.BASELINE, {"owner_id": 1}, "life"),
        rec(Role.MARKER, {}, "life"),
        rec(Role.REREAD, {"owner_id": 0}, "life"),
    ]
    assert MassAssignmentOracle().evaluate(records, ctx()) == []
