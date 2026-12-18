import re

from gva.tools.api.lint import SpecLinter
from gva.tools.api.models import ApiSpec, Operation, ParamInfo


def op(**kw) -> Operation:
    base = dict(op_id="o", method="GET", path="/a", secured=True, response_schemas={"401": {}})
    return Operation(**{**base, **kw})


def spec(*ops, **kw) -> ApiSpec:
    return ApiSpec(operations=list(ops), security_schemes=["b"], **kw)


def rules(*ops, **kw):
    return {h.rule_id for h in SpecLinter(spec(*ops, **kw)).run()}


def test_clean_spec_has_no_hits():
    assert rules(op()) == set()


def test_001_no_security_scheme():
    s = ApiSpec(operations=[op(secured=False)])
    assert "GVA-API-LINT-001" in {h.rule_id for h in SpecLinter(s).run()}


def test_002_unauthenticated_op_beside_secured():
    assert "GVA-API-LINT-002" in rules(op(), op(op_id="p", secured=False))


def test_credential_ops_not_flagged_as_unauthenticated():
    assert "GVA-API-LINT-002" not in rules(op(), op(op_id="login", secured=False, credential_like=True))


def test_003_sequential_integer_id():
    o = op(path="/a/{id}", object_param="id", path_params=[ParamInfo(name="id", location="path", type="integer")])
    assert "GVA-API-LINT-003" in rules(o)


def test_004_005_010_write_schema():
    schema = {"type": "object", "properties": {"id": {"type": "integer", "readOnly": True}, "n": {"type": "string"}}}
    found = rules(op(method="POST", request_schema=schema))
    assert {"GVA-API-LINT-004", "GVA-API-LINT-005", "GVA-API-LINT-010"} <= found


def test_004_not_flagged_when_closed():
    schema = {"type": "object", "additionalProperties": False, "properties": {"n": {"type": "string", "maxLength": 5}}}
    assert rules(op(method="POST", request_schema=schema)) == set()


def test_006_sensitive_response_props():
    s = {"type": "object", "properties": {"user": {"type": "object", "properties": {"password_hash": {}}}}}
    hits = SpecLinter(spec(op(response_schemas={"200": s, "401": {}}))).run()
    assert hits[0].rule_id == "GVA-API-LINT-006" and hits[0].evidence["fields"] == ["user.password_hash"]


def test_007_missing_401():
    assert "GVA-API-LINT-007" in rules(op(response_schemas={"200": {}}))


def test_008_list_without_limit():
    o = op(response_schemas={"200": {"type": "array"}, "401": {}})
    assert "GVA-API-LINT-008" in rules(o)
    paged = op(response_schemas={"200": {"type": "array"}, "401": {}}, query_params=[ParamInfo(name="limit")])
    assert "GVA-API-LINT-008" not in rules(paged)


def test_009_plain_http_server():
    assert "GVA-API-LINT-009" in rules(op(), servers=["http://x"])


def test_hits_are_sorted_and_stable():
    ops = [op(op_id="b", secured=False), op(op_id="a", secured=False), op(op_id="c")]
    first = [(h.rule_id, h.op_id) for h in SpecLinter(spec(*ops)).run()]
    assert first == sorted(first) and first == [(h.rule_id, h.op_id) for h in SpecLinter(spec(*ops)).run()]


def test_empty_spec_no_crash():
    assert SpecLinter(ApiSpec()).run() == []


def test_owasp_ids_valid():
    schema = {"type": "object", "properties": {"id": {"readOnly": True, "type": "string"}}}
    linted = spec(op(method="POST", request_schema=schema, secured=False), op(op_id="z"), servers=["http://x"])
    for h in SpecLinter(linted).run():
        assert re.match(r"^API(10|[1-9]):2023$", h.owasp)
