import re
from pathlib import Path

import httpx
import pytest
import respx
from vuln_app import VulnApp

from gva.errors import ConfigError, ScopeViolation
from gva.scope import SafetyPolicy, Scope, ScopeGuard, ScopeRules
from gva.tools.api.executor import GraphQLGate, RateLimiter, ReplayRefused
from gva.tools.api.models import ApiSpec, Operation, ReplayRequest
from tests.tools.api.conftest import BASE, FakeGuard, make_executor, make_inputs


def req(path="/v2/orders/1", method="GET", identity="alice", **kw):
    return ReplayRequest(
        op_id=kw.pop("op_id", "getOrder"),
        method=method,
        path=path,
        identity=identity,
        oracle=kw.pop("oracle", "t"),
        **kw,
    )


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
    "allow,intrusive,state_changing",
    [(False, True, True), (True, False, True), (True, True, False), (True, False, False), (False, False, False)],
)
async def test_post_refused_unless_every_gate_is_open(allow, intrusive, state_changing):
    app = VulnApp()
    ex = make_executor(
        app,
        inputs=make_inputs(owned=True, allow_state_changing=allow),
        guard=FakeGuard(intrusive=intrusive, state_changing=state_changing),
    )
    with pytest.raises(ReplayRefused):
        await ex.execute(req("/v2/orders", "POST", json_body={"item": "x"}))
    assert app.requests == []


async def test_state_changing_needs_owned_identity():
    ex = make_executor(
        inputs=make_inputs(owned=False, allow_state_changing=True), guard=FakeGuard(intrusive=True, state_changing=True)
    )
    with pytest.raises(ReplayRefused, match="owned"):
        await ex.execute(req("/v2/orders", "POST", json_body={"item": "x"}))


async def test_state_changing_allowed_when_all_gates_open():
    ex = make_executor(
        inputs=make_inputs(owned=True, allow_state_changing=True), guard=FakeGuard(intrusive=True, state_changing=True)
    )
    rec = await ex.execute(req("/v2/orders", "POST", json_body={"item": "x"}))
    assert rec.status == 201


@pytest.mark.parametrize("path", ["/v2/auth/login", "/oauth/token", "/v2/users/1/password-reset"])
async def test_credential_endpoints_refused_even_when_all_gates_open(path):
    app = VulnApp()
    ex = make_executor(
        app,
        inputs=make_inputs(owned=True, allow_state_changing=True),
        guard=FakeGuard(intrusive=True, state_changing=True),
    )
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
        ("mutation { deleteOrder(id: 1) }", False),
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
    ex = make_executor(inputs=make_inputs(graphql_path="/graphql"))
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
        return_value=httpx.Response(302, headers={"location": "http://evil.example/x"})
    )
    evil = respx.get("http://evil.example/x").mock(return_value=httpx.Response(200))
    ex = make_executor(transport="default")
    rec = await ex.execute(req())
    assert rec.status == 302 and route.called and not evil.called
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
        return httpx.Response(
            200,
            json={"you_sent": request.headers["authorization"]},
            headers={"x-powered-by": request.headers["authorization"]},
        )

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
    [
        "/v2/../etc",
        "/a\r\nHost: x",
        "//evil.com/x",
        "http://evil/",
        "/x@evil.com",
        "/a\x00b",
        "/a%2e%2e/b",
        "/a/{id}",
        "v2/orders",
        "/a b",
    ],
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
    ex = make_executor(
        transport=httpx.MockTransport(
            lambda r: httpx.Response(200, json={}, headers={"set-cookie": "s=1", "x-secret": "z", "server": "nginx"})
        )
    )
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


async def test_graphql_body_refused_on_any_other_path():
    # A {"query": ...} POST to a REST path would be a plain write that skipped every state-changing gate.
    app = VulnApp()
    ex = make_executor(app, inputs=make_inputs(graphql_path="/graphql"))
    with pytest.raises(ReplayRefused, match="graphql_path"):
        await ex.execute(req("/v2/orders", "POST", op_id="gql", graphql_query="{ orders { id } }"))
    assert app.requests == []


async def test_graphql_body_refused_when_no_graphql_path_configured():
    app = VulnApp()
    ex = make_executor(app)
    with pytest.raises(ReplayRefused):
        await ex.execute(req("/graphql", "POST", op_id="gql", graphql_query="{ a }"))
    assert app.requests == []


async def test_graphql_mutation_over_get_refused():
    app = VulnApp()
    ex = make_executor(app, inputs=make_inputs(graphql_path="/graphql"))
    with pytest.raises(ReplayRefused, match="read-only"):
        await ex.execute(req("/graphql", op_id="gql", query={"Query": "mutation { deleteOrder(id: 1) }"}))
    assert app.requests == []


@pytest.mark.parametrize("method", ["TRACE", "CONNECT", "PROPFIND", "GET\r\nX: y", ""])
async def test_unknown_methods_never_sent_even_with_every_gate_open(method):
    app = VulnApp()
    ex = make_executor(
        app,
        inputs=make_inputs(owned=True, allow_state_changing=True),
        guard=FakeGuard(intrusive=True, state_changing=True),
    )
    with pytest.raises(ReplayRefused, match="never sent"):
        await ex.execute(req(method=method))
    assert app.requests == []


@pytest.mark.parametrize(
    "location", ["http://[::1", "http://exa mple.com/", "\x00", "https://user@evil.example/", "javascript:alert(1)"]
)
async def test_hostile_location_header_does_not_crash(location):
    ex = make_executor(transport=httpx.MockTransport(lambda r: httpx.Response(302, headers={"location": location})))
    rec = await ex.execute(req())
    assert rec.status == 302 and any("redirect not followed" in r for r in ex.refusals)


async def test_redirect_notes_say_whether_target_is_in_scope():
    ex = make_executor(
        transport=httpx.MockTransport(
            lambda r: httpx.Response(
                301, headers={"location": "/v2/orders/2" if r.url.path.endswith("1") else "http://evil.example/"}
            )
        )
    )
    await ex.execute(req("/v2/orders/1"))
    await ex.execute(req("/v2/orders/9"))
    assert any("(in scope)" in r for r in ex.refusals) and any("(out of scope)" in r for r in ex.refusals)


async def test_token_hidden_by_json_unicode_escapes_is_scrubbed():
    def echo(request):
        token = request.headers["authorization"].split(" ", 1)[1]
        escaped = "".join(f"\\u{ord(c):04x}" for c in token)
        return httpx.Response(
            200, content=('{"seen": "' + escaped + '", "id": 1}').encode(), headers={"content-type": "application/json"}
        )

    ex = make_executor(transport=httpx.MockTransport(echo))
    rec = await ex.execute(req())
    assert "tok-alice-secret" not in rec.model_dump_json()
    assert rec.body_json["seen"] == "[REDACTED]" and "\\u0074" not in rec.body_text


async def test_url_encoded_token_echo_is_scrubbed():
    ex = make_executor(
        transport=httpx.MockTransport(
            lambda r: httpx.Response(200, text="next=" + r.headers["authorization"].replace(" ", "%20"))
        )
    )
    rec = await ex.execute(req())
    assert "tok-alice-secret" not in rec.body_text


@pytest.mark.parametrize("depth", [100, 5_000, 100_000])
async def test_nesting_bomb_body_recorded_without_parsing(depth):
    body = b"[" * depth + b"]" * depth
    ex = make_executor(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=body)))
    rec = await ex.execute(req())
    assert rec.status == 200 and rec.body_json is None


async def test_huge_header_values_are_capped():
    ex = make_executor(transport=httpx.MockTransport(lambda r: httpx.Response(200, headers={"server": "x" * 20_000})))
    rec = await ex.execute(req())
    assert len(rec.headers["server"]) <= ex.MAX_HEADER


async def test_resolution_failure_refuses_instead_of_crashing():
    app = VulnApp()

    async def broken(host):
        raise ConfigError("cannot resolve")

    ex = make_executor(app)
    ex._resolve = broken
    with pytest.raises(ReplayRefused, match="resolve"):
        await ex.execute(req())
    assert app.requests == []


def real_guard(state_changing: bool, flag: bool = True) -> ScopeGuard:
    safety = SafetyPolicy(allow_intrusive=True, allow_state_changing_api=state_changing, non_production=True)
    return ScopeGuard(Scope(allow=ScopeRules(domains=["api.test"]), safety=safety), allow_intrusive_flag=flag)


def guarded_resolve(guard: ScopeGuard, ips: list[str]):
    async def resolve(host):
        guard.check_resolved(host, ips)
        return ips

    return resolve


@pytest.mark.parametrize("state_changing,flag", [(False, True), (True, False)])
async def test_real_scope_guard_refuses_writes_unless_policy_and_flag_allow(state_changing, flag):
    app = VulnApp()
    guard = real_guard(state_changing, flag)
    ex = make_executor(app, inputs=make_inputs(owned=True, allow_state_changing=True), guard=guard)
    ex._resolve = guarded_resolve(guard, ["93.184.216.34"])
    with pytest.raises(ReplayRefused, match="scope does not allow"):
        await ex.execute(req("/v2/orders", "POST", json_body={"item": "x"}))
    assert app.requests == []


async def test_real_scope_guard_allows_a_write_when_everything_agrees():
    guard = real_guard(state_changing=True)
    ex = make_executor(inputs=make_inputs(owned=True, allow_state_changing=True), guard=guard)
    ex._resolve = guarded_resolve(guard, ["93.184.216.34"])
    assert (await ex.execute(req("/v2/orders", "POST", json_body={"item": "x"}))).status == 201


async def test_real_scope_guard_refuses_a_name_that_resolves_to_private_space():
    app = VulnApp()
    guard = real_guard(state_changing=False)
    ex = make_executor(app, guard=guard)
    ex._resolve = guarded_resolve(guard, ["10.0.0.5"])
    with pytest.raises(ReplayRefused, match="outside scope"):
        await ex.execute(req())
    assert app.requests == []
