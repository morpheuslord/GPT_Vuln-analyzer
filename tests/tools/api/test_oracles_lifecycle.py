import pytest
from vuln_app import VulnApp

from gva.tools.api.graph import DependencyGraph
from gva.tools.api.models import ApiInputs, Identity
from gva.tools.api.oracles import LifecycleOracle, OracleContext, VersionDiffOracle
from gva.tools.api.planner import ProbePlanner
from tests.tools.api.conftest import FakeGuard, load_spec, make_executor, make_inputs, probe, run_plan


def owned_inputs(**kw):
    return make_inputs(owned=True, allow_state_changing=True, **kw)


GUARD = dict(intrusive=True, state_changing=True)


async def run_lifecycle(flaws, guard=None):
    spec, inputs = load_spec(), owned_inputs()
    app = VulnApp(set(flaws))
    ex = make_executor(app, inputs=inputs, spec=spec, guard=guard or FakeGuard(**GUARD))
    planner = ProbePlanner(spec, DependencyGraph(spec), inputs)
    creates, skips = planner.plan_lifecycle()
    for rec in await run_plan(ex, creates):
        await run_plan(ex, planner.follow_up(rec))
    return ex.records, skips, spec, inputs, app


async def test_use_after_free_detected():
    records, _, spec, inputs, _ = await run_lifecycle({"uaf"})
    found = LifecycleOracle().evaluate(records, OracleContext(spec, inputs))
    assert [h.rule_id for h in found] == ["GVA-API-LIFE-001"] and len(found[0].records) == 3


async def test_deleted_object_404_no_hit():
    records, _, spec, inputs, _ = await run_lifecycle(set())
    assert len(records) == 4 and LifecycleOracle().evaluate(records, OracleContext(spec, inputs)) == []


async def test_lifecycle_not_planned_when_gates_closed():
    spec = load_spec()
    reqs, skips = ProbePlanner(spec, DependencyGraph(spec), make_inputs(owned=True)).plan_lifecycle()
    assert reqs == [] and "state_changing_disabled" in skips[0]


async def test_lifecycle_refused_by_executor_when_scope_closed():
    records, *_ = await run_lifecycle({"uaf"}, guard=FakeGuard(intrusive=True, state_changing=False))
    assert records == []


async def test_lifecycle_only_deletes_objects_it_created():
    records, _, _, _, app = await run_lifecycle({"uaf"})
    deletes = [r for r in records if r.request.method == "DELETE"]
    assert deletes and all(int(r.request.object_ref) >= 100 for r in deletes)
    assert {1, 2, 3} <= set(app.orders)


def test_follow_up_ignores_failed_or_hostile_create():
    from gva.tools.api.models import ReplayRecord, ReplayRequest

    spec = load_spec()
    planner = ProbePlanner(spec, DependencyGraph(spec), owned_inputs())
    req = ReplayRequest(
        op_id="createOrder", method="POST", path="/v2/orders", identity="alice", oracle="life", purpose="create"
    )
    for body, status in (({"id": "../../x"}, 201), ({"id": 1}, 500), (None, 201), ({"id": None}, 201), ([1], 201)):
        assert planner.follow_up(ReplayRecord(request=req, status=status, body_json=body)) == []


async def test_hierarchy_violation_detected():
    records, _, spec, inputs, _ = await probe({"hierarchy"}, planner_method="plan_hierarchy")
    found = LifecycleOracle().evaluate(records, OracleContext(spec, inputs))
    assert found and all(h.rule_id == "GVA-API-LIFE-002" for h in found)


async def test_hierarchy_ok_on_fixed_app():
    records, _, spec, inputs, _ = await probe(planner_method="plan_hierarchy")
    assert records and LifecycleOracle().evaluate(records, OracleContext(spec, inputs)) == []


async def test_hierarchy_skips_without_parent_ids():
    ids = [
        Identity(label="alice", token_env="ALICE_TOKEN", owns={"orders": ["1"]}),
        Identity(label="bob", token_env="BOB_TOKEN", owns={"orders": ["3"]}),
    ]
    inputs = make_inputs().model_copy(update={"identities": ids})
    records, skips, *_ = await probe(inputs=inputs, planner_method="plan_hierarchy")
    assert records == [] and any("need owned" in s for s in skips)


def version_inputs(**kw):
    return make_inputs(version_prefixes=["/v1", "/v2"], **kw)


async def test_version_diff_old_open_new_closed():
    records, _, spec, inputs, _ = await probe({"v1_open"}, inputs=version_inputs(), planner_method="plan_version_diff")
    found = VersionDiffOracle().evaluate(records, OracleContext(spec, inputs))
    assert found and found[0].detail["old_status"] == 200 and found[0].detail["new_status"] == 401
    assert found[0].rule_id == "GVA-API-VER-001" and found[0].pair is not None


async def test_version_diff_same_behaviour_no_hit():
    records, _, spec, inputs, _ = await probe(inputs=version_inputs(), planner_method="plan_version_diff")
    assert records and VersionDiffOracle().evaluate(records, OracleContext(spec, inputs)) == []


async def test_no_version_prefixes_skips_with_reason():
    records, skips, *_ = await probe(planner_method="plan_version_diff")
    assert records == [] and "version_prefixes" in skips[0]


def test_version_prefix_garbage_rejected():
    for prefix in ("v1", "//x", "/a/../b"):
        with pytest.raises(ValueError):
            ApiInputs(base_url="http://x", har_path="a.har", version_prefixes=[prefix])
