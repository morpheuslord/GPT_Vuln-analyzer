from gva.tools.api.graph import DependencyGraph
from gva.tools.api.models import Identity
from gva.tools.api.oracles import (
    AnonVsAuthOracle,
    ExistenceLeakOracle,
    FieldDiff,
    OracleContext,
    OwnerVsOtherOracle,
    VerbConsistencyOracle,
)
from gva.tools.api.planner import ProbePlanner
from tests.tools.api.conftest import make_inputs, probe


async def hits(oracle_cls, flaws=(), **kw):
    records, skips, spec, inputs, app = await probe(flaws, **kw)
    return oracle_cls().evaluate(records, OracleContext(spec, inputs)), skips, app


async def test_bola_confirmed_with_field_diff_pair():
    found, _, _ = await hits(OwnerVsOtherOracle, {"bola"})
    high = [h for h in found if h.severity >= 3]
    assert high and all(h.rule_id == "GVA-API-BOLA-001" for h in high)
    hit = high[0]
    assert hit.pair.owner.status == 200 and hit.pair.other.status == 200
    assert "item" in hit.field_diff.shared_equal and "note" in hit.field_diff.shared_equal


async def test_bola_not_reported_on_fixed_app():
    assert (await hits(OwnerVsOtherOracle))[0] == []


async def test_public_object_suppressed_and_ambiguous():
    found, _, _ = await hits(OwnerVsOtherOracle, {"bola", "anon_leak"})
    assert found and all(h.ambiguous and h.severity == 0 for h in found)


async def test_empty_2xx_does_not_confirm():
    from gva.tools.api.models import ReplayRecord, ReplayRequest
    from gva.tools.api.oracles import Role

    def rec(identity, role, body):
        req = ReplayRequest(
            op_id="getOrder",
            method="GET",
            path="/v2/orders/1",
            identity=identity,
            oracle="bola",
            object_ref="1",
            purpose=role.value,
        )
        return ReplayRecord(request=req, status=200, body_json=body, body_text=str(body), body_sha256=str(body))

    from tests.tools.api.conftest import load_spec

    records = [rec("alice", Role.OWNER, {"id": 1, "item": "x"}), rec("bob", Role.OTHER, {})]
    assert OwnerVsOtherOracle().evaluate(records, OracleContext(load_spec(), make_inputs())) == []
    records = [rec("alice", Role.OWNER, {"id": 1, "item": "x"}), rec("bob", Role.OTHER, {"error": "nope"})]
    assert OwnerVsOtherOracle().evaluate(records, OracleContext(load_spec(), make_inputs())) == []


async def test_anon_leak_detected():
    found, _, _ = await hits(AnonVsAuthOracle, {"anon_leak"})
    assert found and found[0].rule_id == "GVA-API-AUTH-001" and found[0].severity == 3


async def test_anon_secured_correctly_ok():
    assert (await hits(AnonVsAuthOracle))[0] == []


async def test_existence_leak_403_vs_404():
    found, _, _ = await hits(ExistenceLeakOracle, {"leak_404"})
    assert found and found[0].detail["existing_status"] == 403 and found[0].detail["missing_status"] == 404


async def test_uniform_404_no_leak():
    assert (await hits(ExistenceLeakOracle))[0] == []


async def test_verb_head_bypass():
    found, _, _ = await hits(VerbConsistencyOracle, {"verb_gap"})
    assert any(h.title.startswith("HEAD succeeds") for h in found)


async def test_hidden_verb_from_allow_header():
    found, _, _ = await hits(VerbConsistencyOracle, {"verb_gap"})
    hidden = [h for h in found if "verbs" in h.detail]
    assert hidden and set(hidden[0].detail["verbs"]) == {"PUT", "TRACE"}


async def test_fixed_app_verbs_clean():
    assert (await hits(VerbConsistencyOracle))[0] == []


async def test_single_identity_skips_with_reason():
    inputs = make_inputs()
    inputs = inputs.model_copy(update={"identities": [i for i in inputs.identities if i.label != "bob"]})
    records, skips, *_ = await probe(inputs=inputs)
    assert any("two user identities" in s for s in skips)
    assert OwnerVsOtherOracle().evaluate(records, OracleContext(None, inputs)) == []


async def test_missing_owner_ids_skips_with_reason():
    inputs = make_inputs()
    inputs = inputs.model_copy(update={"identities": [i.model_copy(update={"owns": {}}) for i in inputs.identities]})
    records, skips, *_ = await probe(inputs=inputs)
    assert any("no owner IDs" in s for s in skips) and records == []


async def test_id_walk_cap_respected_by_planner():
    owned = {"orders": [str(n) for n in range(1, 40)]}
    ids = [
        Identity(label="alice", token_env="ALICE_TOKEN", owns=owned),
        Identity(label="bob", token_env="BOB_TOKEN", owns={"orders": ["3"]}),
    ]
    inputs = make_inputs(max_id_walk=3).model_copy(update={"identities": ids})
    from tests.tools.api.conftest import load_spec

    spec = load_spec()
    reqs, _ = ProbePlanner(spec, DependencyGraph(spec), inputs).plan_read_probes()
    assert len({r.object_ref for r in reqs if r.oracle == "bola" and r.identity == "alice"}) <= 3


async def test_unsafe_owned_id_skipped():
    ids = [
        Identity(label="alice", token_env="ALICE_TOKEN", owns={"orders": ["1/../admin", "a b"]}),
        Identity(label="bob", token_env="BOB_TOKEN", owns={"orders": ["3"]}),
    ]
    inputs = make_inputs().model_copy(update={"identities": ids})
    records, skips, *_ = await probe(inputs=inputs)
    assert any("unsafe" in s for s in skips)
    assert all(".." not in r.request.path for r in records)


async def test_every_authz_hit_carries_pair():
    for oracle, flaws in ((OwnerVsOtherOracle, {"bola"}), (AnonVsAuthOracle, {"anon_leak"})):
        found, _, _ = await hits(oracle, flaws)
        assert found and all(h.pair is not None for h in found)


async def test_login_endpoint_never_requested():
    *_, app = await probe({"bola", "anon_leak", "verb_gap", "leak_404"})
    assert app.login_hits == 0 and all("login" not in p for _, p in app.requests)


def test_field_diff_is_sorted_and_nested_paths_dotted():
    diff = FieldDiff.compare({"b": {"z": 1, "a": 2}, "a": 1}, {"a": 1, "b": {"a": 3, "y": 1}})
    assert diff.shared_equal == ["a"] and diff.shared_different == ["b.a"]
    assert diff.only_owner == ["b.z"] and diff.only_other == ["b.y"]


async def test_identical_identities_data_does_not_hide_a_bug():
    # Two identities that own the same ID: the "other" read is legitimate, so a hit must not be raised on fixed app.
    ids = [
        Identity(label="alice", token_env="ALICE_TOKEN", owns={"orders": ["1"]}),
        Identity(label="bob", token_env="BOB_TOKEN", owns={"orders": ["3"]}),
    ]
    inputs = make_inputs().model_copy(update={"identities": ids})
    found, _, _ = await hits(OwnerVsOtherOracle, inputs=inputs)
    assert found == []
