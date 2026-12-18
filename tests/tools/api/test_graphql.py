import base64

import pytest
from vuln_app import VulnApp

from gva.tools.api.executor import GraphQLGate
from gva.tools.api.graph import DependencyGraph
from gva.tools.api.models import ApiSpec, Identity
from gva.tools.api.oracles import GlobalIdCodec, GlobalIdOracle, OracleContext
from gva.tools.api.planner import ProbePlanner
from tests.tools.api.conftest import make_executor, make_inputs, run_plan


def gid(n):
    return GlobalIdCodec.encode("Order", str(n))


def gql_inputs(**kw):
    ids = [
        Identity(label="anon", kind="anonymous"),
        # The app gives alice orders 1 and 2; declaring both keeps her own neighbour ID out of the foreign reads.
        Identity(label="alice", token_env="ALICE_TOKEN", owns={"graphql": [gid(1), gid(2)]}),
        Identity(label="bob", token_env="BOB_TOKEN", owns={"graphql": [gid(3)]}),
    ]
    return make_inputs(graphql_path="/graphql", **kw).model_copy(update={"identities": ids})


async def run(flaws, inputs=None):
    inputs = inputs or gql_inputs()
    ex = make_executor(VulnApp(set(flaws)), inputs=inputs)
    planner = ProbePlanner(ApiSpec(kind="graphql"), DependencyGraph(ApiSpec(kind="graphql")), inputs)
    reqs, skips = planner.plan_graphql()
    return await run_plan(ex, reqs), skips, reqs, inputs


@pytest.mark.parametrize("value", ["", "!!!", "x" * 10_000, "\x00", "bm90LWEtZ2lk", "T3JkZXI6"])
def test_global_id_garbage_does_not_decode(value):
    assert GlobalIdCodec.decode(value) is None


def test_global_id_roundtrip():
    assert GlobalIdCodec.decode(gid(7)) == ("Order", "7")
    assert GlobalIdCodec.decode(base64.b64encode(b"Order/9").decode()) == ("Order", "9")
    assert GlobalIdCodec.decode(base64.b64encode(b"Order:").decode()) is None
    assert GlobalIdCodec.decode(base64.b64encode(b"\xff\xfe").decode()) is None


def test_neighbours_nearest_first_and_never_self():
    near = GlobalIdCodec.neighbours(gid(5), 4)
    assert [GlobalIdCodec.decode(n)[1] for n in near] == ["6", "4", "7", "3"]
    assert GlobalIdCodec.neighbours(gid(0), 2) == [gid(1), gid(2)]
    assert GlobalIdCodec.neighbours(base64.b64encode(b"Order:abc").decode(), 3) == []


async def test_global_id_swap_detected():
    records, _, _, inputs = await run({"gql_global_id"})
    found = GlobalIdOracle().evaluate(records, OracleContext(None, inputs))
    main = [h for h in found if h.pair is not None]
    assert main and all(h.rule_id == "GVA-API-GQL-001" and h.severity == 3 for h in main)


async def test_global_id_swap_blocked_on_fixed_app():
    records, _, _, inputs = await run(set())
    assert GlobalIdOracle().evaluate(records, OracleContext(None, inputs)) == []


async def test_graphql_errors_array_not_a_hit():
    from gva.tools.api.models import ReplayRecord, ReplayRequest
    from gva.tools.api.oracles import Role

    def rec(role, body):
        req = ReplayRequest(
            op_id="g",
            method="POST",
            path="/graphql",
            identity="x",
            oracle="gql",
            object_ref="a",
            purpose=role.value,
            graphql_query="{ a }",
        )
        return ReplayRecord(request=req, status=200, body_json=body, body_text="x")

    good = {"data": {"node": {"id": "1"}}}
    bad = {"data": {"node": {"id": "1"}}, "errors": [{"message": "partial"}]}
    ctx = OracleContext(None, make_inputs(graphql_path="/graphql"))
    assert GlobalIdOracle().evaluate([rec(Role.GQL_OWNER, good), rec(Role.GQL_OTHER, bad)], ctx) == []


async def test_introspection_exposed_flagged():
    records, _, _, inputs = await run({"gql_introspection"})
    found = GlobalIdOracle().evaluate(records, OracleContext(None, inputs))
    assert [h.rule_id for h in found] == ["GVA-API-GQL-002"]


async def test_neighbour_walk_capped():
    _, _, reqs, _ = await run(set(), gql_inputs(max_id_walk=3))
    assert len({r.object_ref for r in reqs if r.identity == "bob" and r.purpose == "gql_other"}) <= 4


async def test_no_mutation_ever_planned():
    _, _, reqs, _ = await run({"gql_global_id"})
    assert reqs and all(GraphQLGate.read_only(r.graphql_query) for r in reqs)


async def test_graphql_path_with_credential_word_refused():
    inputs = gql_inputs().model_copy(update={"graphql_path": "/auth/login/graphql"})
    records, _, reqs, _ = await run(set(), inputs)
    assert reqs and records == []


async def test_missing_inputs_skip_with_reason():
    inputs = make_inputs(graphql_path="/graphql")
    _, skips, _, _ = await run(set(), inputs)
    assert any("Global-ID" in s for s in skips)


async def test_malicious_gid_cannot_break_out_of_query():
    inputs = gql_inputs().model_copy(
        update={
            "identities": [
                Identity(label="alice", token_env="ALICE_TOKEN", owns={"graphql": ['x") { id } } mutation { y(']}),
                Identity(label="bob", token_env="BOB_TOKEN"),
            ]
        }
    )
    _, _skips, reqs, _ = await run(set(), inputs)
    assert not any("mutation" in (r.graphql_query or "") for r in reqs)
