import json
from pathlib import Path

import pytest
import respx

from gva.errors import ConfigError
from gva.tools.api.oracles import OracleContext
from gva.tools.api.traffic import TrafficReader
from tests.tools.api.conftest import make_inputs

HAR = Path(__file__).parents[2] / "fixtures" / "api" / "traffic.har"


def ctx():
    return OracleContext(None, make_inputs(har_path="t.har"))


def test_reads_har_and_jsonl(tmp_path):
    entries = TrafficReader().read(HAR)
    assert len(entries) == 6 and entries[0].method == "POST"
    lines = tmp_path / "t.jsonl"
    row = {"method": "GET", "path": "/v2/orders/1", "status": 200, "credential": "Bearer q", "body": '{"id":1}'}
    lines.write_text(json.dumps(row) + "\n")
    one = TrafficReader().read(lines)
    assert one[0].object_ids == ["orders:1"] and one[0].body_json == {"id": 1}


def test_credentials_hashed_never_stored():
    entries = TrafficReader().read(HAR)
    assert {e.identity for e in entries} == {"cred-1", "cred-2"}
    assert "tok-a" not in json.dumps([e.model_dump() for e in entries])


def test_ownership_learned_from_create_and_list():
    reader = TrafficReader()
    owned = reader.learn_ownership(reader.read(HAR))
    assert owned["orders"]["cred-1"] == {"10", "11"} and owned["orders"]["cred-2"] == {"20"}


def test_cross_identity_access_candidate():
    reader = TrafficReader()
    hits = reader.candidates(reader.read(HAR))
    assert len(hits) == 1 and hits[0].rule_id == "GVA-API-TRAF-001"
    assert hits[0].rule_confidence == 0.35 and hits[0].detail["identity"] == "cred-2"
    assert "false-positive" in hits[0].detail["note"]


def test_shared_public_ids_not_flagged(tmp_path):
    rows = [{"method": "GET", "path": "/orders", "status": 200, "credential": c, "body": '[{"id": 5}]'} for c in "ab"]
    rows.append({"method": "GET", "path": "/orders/5", "status": 200, "credential": "b", "body": '{"id": 5}'})
    f = tmp_path / "t.jsonl"
    f.write_text("\n".join(json.dumps(r) for r in rows))
    reader = TrafficReader()
    assert reader.candidates(reader.read(f)) == []


def test_exposure_and_leak_found_in_traffic():
    reader = TrafficReader()
    found = reader.hits(reader.read(HAR), ctx())
    rules = {h.rule_id for h in found}
    assert {"GVA-API-TRAF-001", "GVA-API-LEAK-002", "GVA-API-DATA-001"} <= rules


@pytest.mark.parametrize(
    "text", ["", "not json", '{"log": {}}', '{"log": {"entries": [{"request": 1}]}}', "[1, 2]", "\x00\x01"]
)
def test_malformed_traffic_raises_config_error(tmp_path, text):
    f = tmp_path / "bad.har"
    f.write_text(text)
    with pytest.raises(ConfigError):
        TrafficReader().read(f)


def test_missing_file_raises_config_error(tmp_path):
    with pytest.raises(ConfigError):
        TrafficReader().read(tmp_path / "nope.har")


def test_entry_cap_enforced(tmp_path):
    f = tmp_path / "t.jsonl"
    f.write_text("\n".join(json.dumps({"method": "GET", "path": f"/a/{i}", "status": 200}) for i in range(50)))
    assert len(TrafficReader(max_entries=10).read(f)) == 10


def test_binary_and_huge_entries_skipped(tmp_path):
    rows = [
        {"method": "GET", "path": "/a", "status": 200, "body": "x" * 300_000},
        {"method": "GET", "path": "/b", "status": 200, "body": "\x00bin"},
        {"method": "GET", "path": 5, "status": 200},
        {"path": "/c", "status": "ok"},
    ]
    f = tmp_path / "t.jsonl"
    f.write_text("\n".join(json.dumps(r) for r in rows))
    entries = TrafficReader().read(f)
    assert [e.path for e in entries] == ["/a", "/b"] and all(e.body_text == "" for e in entries)


@respx.mock(assert_all_mocked=True, assert_all_called=False)
def test_traffic_mode_sends_no_http():
    reader = TrafficReader()
    reader.hits(reader.read(HAR), ctx())
    assert len(respx.calls) == 0


def test_deeply_nested_har_is_config_error(tmp_path):
    f = tmp_path / "deep.har"
    f.write_text('{"log": ' + "[" * 100_000 + "]" * 100_000 + "}")
    with pytest.raises(ConfigError):
        TrafficReader().read(f)


def test_nested_body_is_kept_as_text_only(tmp_path):
    f = tmp_path / "t.jsonl"
    f.write_text(json.dumps({"method": "GET", "path": "/a", "status": 200, "body": "[" * 5000 + "]" * 5000}))
    [entry] = TrafficReader().read(f)
    assert entry.body_json is None


def test_credential_endpoint_bodies_are_dropped(tmp_path):
    rows = [
        {"method": "POST", "path": "/v2/auth/login", "status": 200, "body": '{"access_token": "eyJhbGciOi.x.y"}'},
        {"method": "POST", "path": "/oauth/token", "status": 200, "body": '{"refresh_token": "r-123456789"}'},
    ]
    f = tmp_path / "t.jsonl"
    f.write_text("\n".join(json.dumps(r) for r in rows))
    entries = TrafficReader().read(f)
    assert all(e.body_text == "" and e.body_json is None for e in entries)
    assert "eyJ" not in json.dumps([e.model_dump() for e in entries])


def test_echoed_credential_is_scrubbed_from_bodies(tmp_path):
    row = {
        "method": "GET",
        "path": "/v2/me",
        "status": 200,
        "credential": "Bearer tok-very-secret-1",
        "body": '{"you": "Bearer tok-very-secret-1", "raw": "tok-very-secret-1"}',
    }
    f = tmp_path / "t.jsonl"
    f.write_text(json.dumps(row))
    [entry] = TrafficReader().read(f)
    assert "tok-very-secret-1" not in entry.model_dump_json() and entry.body_json["raw"] == "[REDACTED]"


@pytest.mark.parametrize("credential", [5, ["a"], {"x": 1}, None, True])
def test_odd_credential_values_do_not_crash(tmp_path, credential):
    f = tmp_path / "t.jsonl"
    f.write_text(json.dumps({"method": "GET", "path": "/a/1", "status": 200, "credential": credential}))
    [entry] = TrafficReader().read(f)
    assert entry.identity == "anon"
