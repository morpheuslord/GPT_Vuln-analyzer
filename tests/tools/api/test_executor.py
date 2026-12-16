import re
from pathlib import Path

import httpx
import pytest
import respx

from gva.errors import ScopeViolation
from gva.tools.api.executor import GraphQLGate, RateLimiter, ReplayRefused
from gva.tools.api.models import ApiSpec, Operation, ReplayRequest
from tests.tools.api.conftest import BASE, FakeGuard, make_executor, make_inputs
from vuln_app import VulnApp


def req(path="/v2/orders/1", method="GET", identity="alice", **kw):
    return ReplayRequest(op_id=kw.pop("op_id", "getOrder"), method=method, path=path, identity=identity,
                         oracle=kw.pop("oracle", "t"), **kw)


async def test_get_in_scope_is_sent():
    app = VulnApp()
    ex = make_executor(app)
    rec = await ex.execute(req())
    assert rec.status == 200 and rec.body_json["item"] == "lamp"
    assert app.requests == [("GET", "/v2/orders/1")]


async def test_out_of_scope_url_refused_nothing_sent():
    app = VulnApp()
    ex = make_executor(app, guard=FakeGuard(hosts=("other.test",)))
    with pytest.raises(ReplayRefused):
        await ex.execute(req())
    assert app.requests == [] and ex.refusals


async def test_hostname_resolving_out_of_scope_refused():
    app = VulnApp()

    async def bad_resolve(host):
        raise ScopeViolation("10.9.9.9 is out of scope")

    ex = make_executor(app)
    ex._resolve = bad_resolve
    with pytest.raises(ReplayRefused):
        await ex.execute(req())
    assert app.requests == []


@pytest.mark.parametrize(
    "guard_kw,allow",
    [({}, False), ({"intrusive": True}, False), ({"intrusive": True, "state_changing": True}, False),
     ({"state_changing": True}, False)],
)
async def test_post_refused_without_state_changing_flags(guard_kw, allow):
    app = VulnApp()
    ex = make_executor(app, inputs=make_inputs(owned=True, allow_state_changing=allow), guard=FakeGuard(**guard_kw))
    with pytest.raises(ReplayRefused):
        await ex.execute(req("/v2/orders", "POST", json_body={"item": "x"}))
    assert app.requests == []


async def test_state_changing_needs_owned_identity():
    ex = make_executor(inputs=make_inputs(owned=False, allow_state_changing=True),
                       guard=FakeGuard(intrusive=True, state_changing=True))
    with pytest.raises(ReplayRefused, match="owned"):
        await ex.execute(req("/v2/orders", "POST", json_body={"item": "x"}))


async def test_state_changing_allowed_when_all_gates_open():
    ex = make_executor(inputs=make_inputs(owned=True, allow_state_changing=True),
                       guard=FakeGuard(intrusive=True, state_changing=True))
    rec = await ex.execute(req("/v2/orders", "POST", json_body={"item": "x"}))
    assert rec.status == 201


@pytest.mark.parametrize("path", ["/v2/auth/login", "/oauth/token", "/v2/users/1/password-reset"])
async def test_credential_endpoints_refused_even_when_all_gates_open(path):
    app = VulnApp()
    ex = make_executor(app, inputs=make_inputs(owned=True, allow_state_changing=True),
                       guard=FakeGuard(intrusive=True, state_changing=True))
    with pytest.raises(ReplayRefused, match="credential"):
        await ex.execute(req(path, "POST"))
    assert app.login_hits == 0


async def test_spec_flagged_credential_op_refused():
    spec = ApiSpec(operations=[Operation(op_id="weird", method="GET", path="/x", credential_like=True)])
    ex = make_executor(spec=spec)
    with pytest.raises(ReplayRefused):
        await ex.execute(req("/x", op_id="weird"))


async def test_extra_deny_paths():
    ex = make_executor(inputs=make_inputs(extra_deny_paths=["/admin"]))
    with pytest.raises(ReplayRefused, match="deny list"):
        await ex.execute(req("/v2/admin/panel"))


@pytest.mark.parametrize(
    "doc,ok",
    [
        ('query { node(id: "x") { id } }', True),
        ("{ orders { id } }", True),
        ('mutation { deleteOrder(id: 1) }', False),
        ("# hi\nmutation { x }", False),
        ('query Q { a(s: "mutation { b }") }', True),
        ("subscription { a }", False),
        ("query { a ", False),
        ("", False),
        ("} {", False),
        ("query { mutation }", True),
        ("query A { a } mutation B { b }", False),
    ],
)
def test_graphql_gate(doc, ok):
    assert GraphQLGate.read_only(doc) is ok


async def test_graphql_query_allowed_mutation_refused():
    ex = make_executor()
    good = req("/graphql", "POST", op_id="gql", graphql_query='query { node(id: "x") { id } }')
    assert (await ex.execute(good)).status == 200
    bad = req("/graphql", "POST", op_id="gql", graphql_query="mutation { x }")
    with pytest.raises(ReplayRefused):
        await ex.execute(bad)


async def test_graphql_get_method_with_query_refused():
    ex = make_executor()
    with pytest.raises(ReplayRefused):
        await ex.execute(req("/graphql", "PUT", graphql_query="{ a }"))


@respx.mock
async def test_redirect_not_followed_and_offsite_location_noted():
    route = respx.get(f"{BASE}/v2/orders/1").mock(
        return_value=httpx.Response(302, headers={"location": "http://evil.example/x"}))
    evil = respx.get("http://evil.example/x").mock(return_value=httpx.Response(200))
    ex = make_executor(transport=httpx.MockTransport(lambda r: respx.mock.handler(r) if False else httpx.Response(302, headers={"location": "http://evil.example/x"})))
    rec = await ex.execute(req())
    assert rec.status == 302 and not evil.called and not route.called
    assert any("evil.example" in r for r in ex.refusals)


async def test_rate_limit_spaces_requests():
    now = [0.0]
    sleeps = []

    async def fake_sleep(s):
        sleeps.append(s)
        now[0] += s

    limiter = RateLimiter(2.0, clock=lambda: now[0], sleep=fake_sleep)
    for _ in range(3):
        await limiter.acquire()
    assert sleeps == [0.5, 0.5]


async def test_request_budget_enforced():
    ex = make_executor(inputs=make_inputs(max_requests=2))
    await ex.execute(req())
    await ex.execute(req())
    with pytest.raises(ReplayRefused, match="budget"):
        await ex.execute(req())


async def test_id_walk_cap():
    ex = make_executor(inputs=make_inputs(max_id_walk=2))
    await ex.execute(req("/v2/orders/1", object_ref="1"))
    await ex.execute(req("/v2/orders/2", object_ref="2"))
    await ex.execute(req("/v2/orders/1", object_ref="1"))  # a repeat is not a new ID
    with pytest.raises(ReplayRefused, match="walk"):
        await ex.execute(req("/v2/orders/3", object_ref="3"))


async def test_token_scrubbed_from_body_and_headers():
    def echo(request):
        return httpx.Response(200, json={"you_sent": request.headers["authorization"]},
                              headers={"x-powered-by": request.headers["authorization"]})

    ex = make_executor(transport=httpx.MockTransport(echo))
    rec = await ex.execute(req())
    assert "tok-alice-secret" not in rec.model_dump_json()
    assert "[REDACTED]" in rec.body_text


async def test_token_never_in_record_request_echo():
    ex = make_executor()
    rec = await ex.execute(req())
    assert "tok-" not in rec.request.model_dump_json()


async def test_missing_token_env_refused():
    ex = make_executor()
    ex._env = {}
    with pytest.raises(ReplayRefused, match="not set"):
        await ex.execute(req())


async def test_response_body_capped():
    class Endless(httpx.AsyncByteStream):
        async def __aiter__(self):
            for _ in range(500):
                yield b"a" * 100_000

    ex = make_executor(transport=httpx.MockTransport(lambda r: httpx.Response(200, stream=Endless())))
    rec = await ex.execute(req())
    assert len(rec.body_text) <= ex.MAX_RECORDED


async def test_connect_error_recorded_not_raised():
    def boom(request):
        raise httpx.ConnectError("down")

    ex = make_executor(transport=httpx.MockTransport(boom))
    rec = await ex.execute(req())
    assert rec.status is None and rec.error == "ConnectError"


@pytest.mark.parametrize(
    "path",
    ["/v2/../etc", "/a\r\nHost: x", "//evil.com/x", "http://evil/", "/x@evil.com", "/a\x00b", "/a%2e%2e/b",
     "/a/{id}", "v2/orders", "/a b"],
)
async def test_hostile_path_inputs_refused(path):
    app = VulnApp()
    ex = make_executor(app)
    with pytest.raises(ReplayRefused):
        await ex.execute(req(path))
    assert app.requests == []


async def test_hostile_query_refused():
    ex = make_executor()
    with pytest.raises(ReplayRefused):
        await ex.execute(req(query={"a": "b\r\nX: y"}))


async def test_unknown_identity_refused():
    ex = make_executor()
    with pytest.raises(ReplayRefused, match="identity"):
        await ex.execute(req(identity="mallory"))


async def test_only_allowlisted_headers_recorded():
    ex = make_executor(transport=httpx.MockTransport(
        lambda r: httpx.Response(200, json={}, headers={"set-cookie": "s=1", "x-secret": "z", "server": "nginx"})))
    rec = await ex.execute(req())
    assert set(rec.headers) <= {"content-type", "server", "content-length"} and "set-cookie" not in rec.headers


async def test_refused_requests_are_listed():
    ex = make_executor()
    with pytest.raises(ReplayRefused):
        await ex.execute(req("/v2/auth/login"))
    assert len(ex.refusals) == 1


def test_no_other_module_imports_http_clients():
    pkg = Path(__file__).parents[3] / "src" / "gva" / "tools" / "api"
    pattern = re.compile(r"^\s*(import|from)\s+(httpx|socket|urllib\.request|requests|aiohttp)\b", re.MULTILINE)
    offenders = [p.name for p in pkg.glob("*.py") if p.name != "executor.py" and pattern.search(p.read_text())]
    assert offenders == []
