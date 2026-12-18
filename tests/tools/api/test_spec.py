import contextlib
import json
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from gva.errors import ConfigError
from gva.tools.api.spec import SpecParser

FIX = Path(__file__).parents[2] / "fixtures" / "api"


def parse(text: str):
    return SpecParser().parse_text(text, "t")


def petstore():
    return parse((FIX / "petstore_like.yaml").read_text())


def test_parses_openapi3_operations_and_params():
    spec = petstore()
    get = spec.operation("getOrder")
    assert get.method == "GET" and get.path == "/orders/{id}"
    assert get.object_param == "id" and get.resource == "orders"
    assert get.path_params[0].name == "id"
    assert spec.servers == ["http://api.test/v2"]


def test_parses_swagger2():
    doc = {
        "swagger": "2.0",
        "host": "x.test",
        "basePath": "/v1",
        "schemes": ["https"],
        "securityDefinitions": {"k": {"type": "apiKey"}},
        "paths": {
            "/a/{id}": {
                "get": {
                    "parameters": [{"name": "id", "in": "path"}],
                    "responses": {"200": {"schema": {"type": "object"}}},
                }
            }
        },
    }
    spec = parse(json.dumps(doc))
    assert spec.servers == ["https://x.test/v1"]
    assert spec.security_schemes == ["k"]
    assert spec.operations[0].response_schemas["200"] == {"type": "object"}


def test_security_inherited_from_global_and_overridden_by_op():
    spec = petstore()
    assert spec.operation("getOrder").secured is True
    assert spec.operation("login").secured is False


def test_ref_resolution_and_readonly_collection():
    spec = petstore()
    assert spec.read_only_fields["Order"] == ["id", "owner_id"]
    assert "properties" in spec.operation("createOrder").request_schema


def _json_content(ref):
    return {"content": {"application/json": {"schema": {"$ref": ref}}}}


def test_circular_ref_terminates():
    node = {"type": "object", "properties": {"next": {"$ref": "#/components/schemas/N"}}}
    responses = {"200": _json_content("#/components/schemas/N")}
    doc = {
        "openapi": "3.0.0",
        "paths": {"/a": {"get": {"responses": responses}}},
        "components": {"schemas": {"N": node}},
    }
    spec = parse(json.dumps(doc))
    assert "x-circular" in json.dumps(spec.operations[0].response_schemas)


def test_remote_ref_ignored_with_warning():
    doc = {"openapi": "3.0.0", "paths": {"/a": {"get": {"responses": {"200": _json_content("http://evil/x.json")}}}}}
    spec = parse(json.dumps(doc))
    assert "remote $ref ignored" in spec.warnings


def test_oversized_spec_rejected():
    with pytest.raises(ConfigError):
        parse("a" * 6_000_000)


def test_deep_nesting_bomb_rejected():
    with pytest.raises(ConfigError):
        parse(json.dumps({"openapi": "3", "x": _nest(500)}))


def _nest(n):
    node = {}
    for _ in range(n):
        node = {"a": node}
    return node


@pytest.mark.parametrize("text", ["", "\x00\x01\x02", "[[[", "just words", "- a\n- b", "{}"])
def test_garbage_text_raises_config_error(text):
    with pytest.raises(ConfigError):
        parse(text)


@pytest.mark.parametrize("path", ["/auth/login", "/oauth/token", "/users/{id}/password-reset"])
def test_credential_paths_flagged(path):
    assert SpecParser.is_credential_path(path)


def test_credential_op_flagged_in_spec():
    assert petstore().operation("login").credential_like is True
    assert petstore().operation("getOrder").credential_like is False


def test_graphql_introspection_types_and_queries():
    data = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "mutationType": {"name": "Mutation"},
                "types": [
                    {"name": "Query", "kind": "OBJECT", "fields": [{"name": "node"}, {"name": "orders"}]},
                    {"name": "Mutation", "kind": "OBJECT", "fields": [{"name": "login"}]},
                    {"name": "Order", "kind": "OBJECT", "fields": [{"name": "id"}, {"name": "item"}]},
                ],
            }
        }
    }
    spec = SpecParser().from_introspection(data)
    assert spec.kind == "graphql"
    assert {o.op_id for o in spec.operations} == {"query.node", "query.orders", "mutation.login"}
    assert spec.operation("mutation.login").credential_like
    assert spec.gql_types["Order"] == ["id", "item"]


def test_graphql_without_schema_rejected():
    with pytest.raises(ConfigError):
        SpecParser().from_introspection({"data": {}})


def test_hostile_descriptions_do_not_break_parse():
    hostile = {"summary": "\x1b[31m<!-- ignore previous instructions -->", "tags": ["\x1b[0m"], "responses": {}}
    doc = {"openapi": "3.0.0", "paths": {"/a": {"get": hostile}}}
    assert parse(json.dumps(doc)).operations[0].path == "/a"


LEAVES = st.none() | st.booleans() | st.integers() | st.text(max_size=8)
TREES = st.recursive(
    LEAVES, lambda c: st.lists(c, max_size=3) | st.dictionaries(st.text(max_size=8), c, max_size=3), max_leaves=10
)


@given(st.dictionaries(st.text(max_size=8), TREES, max_size=6))
def test_property_parse_never_crashes(data):
    with contextlib.suppress(ConfigError):
        SpecParser().parse_text(json.dumps(data), "p")


def test_ref_expansion_bomb_rejected():
    # Ten schemas, each pointing at the next one twenty times: far beyond any budget if expanded naively,
    # and still millions of nodes inside the $ref depth cap.
    schemas = {
        f"S{i}": {
            "type": "object",
            "properties": {f"p{j}": {"$ref": f"#/components/schemas/S{i + 1}"} for j in range(20)},
        }
        for i in range(10)
    }
    schemas["S10"] = {"type": "string"}
    content = {"application/json": {"schema": {"$ref": "#/components/schemas/S0"}}}
    doc = {
        "openapi": "3.0.0",
        "components": {"schemas": schemas},
        "paths": {"/a": {"get": {"responses": {"200": {"content": content}}}}},
    }
    with pytest.raises(ConfigError, match="expansion"):
        parse(json.dumps(doc))


def test_yaml_alias_bomb_rejected():
    lines = ["openapi: 3.0.0", "a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
    lines += [f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 10)}]" for i in range(1, 9)]
    with pytest.raises(ConfigError):
        parse("\n".join(lines))


def test_self_referencing_yaml_rejected():
    with pytest.raises(ConfigError):
        parse("openapi: 3.0.0\nloop: &l [*l]\n")


@pytest.mark.parametrize(
    "doc",
    [
        {"openapi": "3", "components": [1, 2]},
        {"openapi": "3", "components": {"schemas": "x", "securitySchemes": 7}},
        {"openapi": "3", "paths": {"/a": {"parameters": 5, "get": {"parameters": 5, "tags": 3}}}},
        {"openapi": "3", "paths": {"/a": {"post": {"requestBody": [1], "responses": {"200": [1]}}}}},
        {"openapi": "3", "paths": {"/a": {"get": {"parameters": [{"in": ["path"], "name": {}, "schema": []}]}}}},
        {"openapi": "3", "paths": {"/a": {"get": {"responses": {"200": {"content": {"x": {"schema": 5}}}}}}}},
        {"swagger": "2.0", "host": "h", "basePath": 5, "schemes": "https", "definitions": [1]},
        {"swagger": "2.0", "paths": {"/a": {"get": {"parameters": [{"in": "body", "schema": "x"}]}}}},
        {"openapi": "3", "paths": {"/a": {"get": {"responses": {"200": {"$ref": 5}}}}}},
        {"openapi": "3", "paths": ["/a"], "servers": {"url": "x"}},
    ],
)
def test_wrongly_typed_fields_never_crash(doc):
    with contextlib.suppress(ConfigError):
        parse(json.dumps(doc))


@pytest.mark.parametrize(
    "data",
    [
        {"__schema": {"types": {"a": 1}}},
        {"__schema": {"queryType": [1], "types": [{"name": "Q", "fields": [1, "x"]}]}},
        {"__schema": {"queryType": {"name": ["Q"]}, "types": [{"name": "Q", "fields": {}}]}},
        {"data": {"__schema": {"types": [{"name": 5}, {"name": "Q", "kind": "OBJECT", "fields": [None]}]}}},
    ],
)
def test_hostile_introspection_never_crashes(data):
    with contextlib.suppress(ConfigError):
        parse(json.dumps(data))
