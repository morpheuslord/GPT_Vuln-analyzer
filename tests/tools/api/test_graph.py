from gva.tools.api.graph import DependencyGraph
from gva.tools.api.models import ApiSpec, Operation


def op(method, path, **kw):
    obj = path.rsplit("/", 1)[-1]
    obj = obj[1:-1] if obj.startswith("{") else None
    return Operation(op_id=f"{method} {path}", method=method, path=path, object_param=obj, **kw)


def graph(*ops):
    return DependencyGraph(ApiSpec(operations=list(ops)))


def test_producer_consumer_links():
    g = graph(op("POST", "/v2/orders"), op("GET", "/v2/orders/{id}"), op("DELETE", "/v2/orders/{id}"))
    assert [o.method for o in g.producers("orders")] == ["POST"]
    assert {o.method for o in g.consumers("orders")} == {"GET", "DELETE"}


def test_nested_resource_hierarchy():
    g = graph(op("GET", "/v2/users/{uid}/orders/{id}"))
    assert g.parent_of("orders") == "users" and g.parent_of("users") is None
    assert g.resource_of(g.spec.operations[0]) == "orders"


def test_creation_order_parent_first():
    g = graph(op("POST", "/users/{uid}/orders"), op("POST", "/users"))
    assert [o.path for o in g.creation_order()] == ["/users", "/users/{uid}/orders"]


def test_cycle_does_not_hang():
    g = graph(op("POST", "/a/{x}/b"), op("POST", "/b/{y}/a"))
    assert len(g.creation_order()) == 2


def test_no_ops_empty_graph():
    g = graph()
    assert g.creation_order() == [] and g.object_ops() == [] and g.producers("x") == []


def test_credential_ops_not_object_ops():
    assert graph(op("GET", "/login/{id}", credential_like=True)).object_ops() == []


async def test_vuln_app_serves_and_logs_login_hits():
    import httpx

    from vuln_app import VulnApp

    app = VulnApp()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://api.test") as c:
        r = await c.get("/v2/orders/3", headers={"Authorization": "Bearer tok-alice-secret"})
        assert r.status_code == 404  # the fixed app does not reveal bob's order to alice
        r = await c.get("/v2/orders/1", headers={"Authorization": "Bearer tok-alice-secret"})
        assert r.status_code == 200
    assert app.login_hits == 0
